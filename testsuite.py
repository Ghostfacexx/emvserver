import socket
import sys
from datetime import datetime
from binascii import hexlify, unhexlify
from plugins.mod_emv7 import handle_data, parse_tlv, build_tlv, encode_varint, decode_varint
import os
import uuid
import threading
import time
import xml.etree.ElementTree as ET
import logging
# Setup logging to file
logging.basicConfig(filename='/root/emv/testsuitelog.txt', level=logging.INFO, format='[%(asctime)s] %(message)s')
# Monkey patch for DES weak key check
from Crypto.Cipher import DES3
DES3.weak_keys = []
DES3.semiweak_keys = []
# Logger for test output
def log_with_time(logger_func, message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    logger_func(f"[{timestamp}] {message}")
def print_logger(msg):
    print(msg)
    sys.stdout.flush()
# Helper to convert hex string to bytes with validation
def hex_to_bytes(hex_str):
    if len(hex_str) % 2 != 0:
        raise ValueError(f"Odd-length hex string: {hex_str}")
    try:
        return unhexlify(hex_str)
    except Exception as e:
        raise ValueError(f"Invalid hex string {hex_str}: {e}")
# Helper to find TLV by tag
def find_tlv(tlvs, tag):
    if not isinstance(tlvs, list):
        tlvs = [tlvs] if tlvs else []
    for tlv in tlvs:
        if not isinstance(tlv, dict):
            continue
        if tlv.get('tag') == tag:
            return tlv
        if tlv.get('children'):
            result = find_tlv(tlv['children'], tag)
            if result:
                return result
    return None
# Helper to flatten nested TLV lists for analysis
def flatten_tlvs(tlvs):
    flat = []
    if not isinstance(tlvs, list):
        tlvs = [tlvs] if tlvs else []
    for tlv in tlvs:
        if isinstance(tlv, list):
            flat.extend(flatten_tlvs(tlv))
        elif isinstance(tlv, dict):
            flat.append(tlv)
    return flat
# Function to analyze AIP and CVM from TLVs
def analyze_aip_cvm(tlvs, test_id, is_top=True):
    aips = []
    cvms = []
    tlvs = flatten_tlvs(tlvs)
    for tlv in tlvs:
        if not isinstance(tlv, dict):
            continue
        if tlv.get('tag') == 0x82:
            val = hexlify(tlv['value']).decode().upper()
            functions = []
            if len(tlv['value']) == 2:
                byte1 = tlv['value'][0]
                if byte1 & 0x80:
                    functions.append('SDA supported')
                if byte1 & 0x40:
                    functions.append('DDA supported')
                if byte1 & 0x20:
                    functions.append('Cardholder verification is supported')
                if byte1 & 0x10:
                    functions.append('Terminal risk management is to be performed')
                if byte1 & 0x08:
                    functions.append('Issuer authentication is supported')
                if byte1 & 0x04:
                    functions.append('On device cardholder verification supported')
                if byte1 & 0x01:
                    functions.append('CDA supported')
            aips.append((val, functions))
        if tlv.get('tag') == 0x8E:
            val = hexlify(tlv['value']).decode().upper()
            methods = []
            value_bytes = tlv['value']
            if len(value_bytes) > 8:
                cvm_bytes = value_bytes[8:]
                for i in range(0, len(cvm_bytes), 2):
                    if i + 2 <= len(cvm_bytes):
                        cvm_code = hexlify(cvm_bytes[i:i+2]).decode().upper()
                        if cvm_code == '0203':
                            methods.append('Enciphered PIN verified online (fail if unsuccessful)')
                        elif cvm_code == '1E03':
                            methods.append('Signature (paper) (fail if unsuccessful)')
                        elif cvm_code == '1F03':
                            methods.append('No CVM Required (fail if unsuccessful)')
                        elif cvm_code == '4203':
                            methods.append('Enciphered PIN verified online (continue if unsuccessful)')
                        elif cvm_code == '4403':
                            methods.append('Enciphered PIN verification by ICC (continue if unsuccessful)')
                        elif cvm_code == '4103':
                            methods.append('Plaintext PIN verification by ICC (continue if unsuccessful)')
            cvms.append((val, methods))
        if tlv.get('children'):
            sub_result = analyze_aip_cvm(tlv['children'], test_id, False)
            if sub_result is None:
                sub_aips, sub_cvms = [], []
            else:
                sub_aips, sub_cvms = sub_result
            aips.extend(sub_aips)
            cvms.extend(sub_cvms)
    if is_top:
        log_with_time(print_logger, f"Analysis for {test_id}:")
        for i, (val, funcs) in enumerate(aips, 1):
            log_with_time(print_logger, f"AIP {i}: {val}")
            for func in funcs:
                log_with_time(print_logger, f" - {func}")
        for i, (val, methods) in enumerate(cvms, 1):
            log_with_time(print_logger, f"CVM List {i}: {val}")
            for method in methods:
                log_with_time(print_logger, f" - {method}")
        supported = set()
        for _, methods in cvms:
            for method in methods:
                if 'online' in method.lower():
                    supported.add('Online PIN')
                if 'icc' in method.lower():
                    supported.add('Offline PIN')
                if 'signature' in method.lower():
                    supported.add('Signature')
                if 'no cvm' in method.lower():
                    supported.add('No CVM')
        log_with_time(print_logger, "Supported Authentications:")
        for auth in supported:
            log_with_time(print_logger, f" - {auth}")
        if 'Offline PIN' in supported:
            log_with_time(print_logger, "Supports offline service PIN: Yes")
        else:
            log_with_time(print_logger, "Supports offline service PIN: No")
        if 'Signature' in supported:
            log_with_time(print_logger, "Supports signature: Yes")
        else:
            log_with_time(print_logger, "Supports signature: No")
        if len(supported) > 1:
            log_with_time(print_logger, "Supports both and more.")
    if not aips and not cvms:
        return None
    return aips, cvms
# Server to process EMV data in real time
def run_server():
    HOST = '0.0.0.0'
    PORT = 12345
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind((HOST, PORT))
        server_socket.listen(5)
        log_with_time(print_logger, f"EMV Modification Server running on {HOST}:{PORT}")
        while True:
            conn, addr = server_socket.accept()
            state = {}
            with conn:
                log_with_time(print_logger, f"Connection established from {addr}")
                data = conn.recv(4096)
                if not data:
                    log_with_time(print_logger, "No data received; closing connection")
                    continue
                try:
                    modified = handle_data(print_logger, data, state)
                    if modified is None:
                        raise ValueError("handle_data returned None")
                    conn.sendall(modified)
                    log_with_time(print_logger, f"Processed and sent modified data to {addr}")
                except Exception as e:
                    error_msg = f"Processing error: {str(e)}".encode()
                    conn.sendall(error_msg)
                    log_with_time(print_logger, f"Error during processing for {addr}: {e}")
# Client to send test cases and verify results
def run_client(test_cases):
    HOST = 'localhost'
    PORT = 12345
    def wrap_emv(emv_bytes):
        return b'\x0a' + encode_varint(len(emv_bytes)) + emv_bytes
    def unwrap_emv(serialized):
        if serialized[0] != 0x0a:
            raise ValueError("Invalid NFCData format")
        pos = 1
        length, pos = decode_varint(serialized, pos)
        return serialized[pos:pos + length]
    results = []
    for test_id, tlvs, test_state, expected in test_cases:
        if not tlvs:
            log_with_time(print_logger, f"Test {test_id} skipped: No valid TLVs provided")
            results.append((test_id, False))
            continue
        analyze_aip_cvm(tlvs, test_id)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
            try:
                client_socket.connect((HOST, PORT))
                emv_data = build_tlv(tlvs)
                if not emv_data:
                    log_with_time(print_logger, f"Test {test_id} failed: Invalid TLV data for building")
                    results.append((test_id, False))
                    continue
                data = wrap_emv(emv_data)
                client_socket.sendall(data)
                response = client_socket.recv(4096)
                try:
                    modified_emv = unwrap_emv(response)
                except ValueError:
                    log_with_time(print_logger, f"Test {test_id} server error: {response.decode()}")
                    results.append((test_id, False))
                    continue
                modified_tlvs = parse_tlv(modified_emv)
                log_with_time(print_logger, f"Test {test_id} response TLVs: {modified_tlvs}")
                passed = True
                for tag, expected_value in expected.items():
                    try:
                        tag_int = int(tag, 16) if isinstance(tag, str) else tag
                    except ValueError:
                        log_with_time(print_logger, f"Test {test_id} failed: Invalid tag {tag}")
                        passed = False
                        continue
                    tlv = find_tlv(modified_tlvs, tag_int)
                    if callable(expected_value):
                        if not tlv or not expected_value(tlv):
                            log_with_time(print_logger, f"Test {test_id} failed for tag {tag}: validation function failed")
                            passed = False
                        else:
                            log_with_time(print_logger, f"Test {test_id} passed for tag {tag}: validation function passed")
                    else:
                        actual = hexlify(tlv['value']).decode().upper() if tlv else None
                        if actual != expected_value:
                            log_with_time(print_logger, f"Test {test_id} failed for tag {tag}: expected {expected_value}, got {actual}")
                            passed = False
                        else:
                            log_with_time(print_logger, f"Test {test_id} passed for tag {tag}: {expected_value}")
                results.append((test_id, passed))
            except Exception as e:
                log_with_time(print_logger, f"Test {test_id} failed with error: {e}")
                results.append((test_id, False))
    return results
# Method to generate output file testlog.txt in /root/emv
def generate_testlog(results):
    log_path = '/root/emv/testlog.txt'
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, 'a') as f:
        f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Test Suite Results:\n")
        for test_id, passed in results:
            status = "PASSED" if passed else "FAILED"
            f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Test {test_id}: {status}\n")
# Test cases derived from provided HCE XMLs
def get_test_cases():
    visa_tlvs = [
        {'tag': 0x84, 'length': 7, 'value': hex_to_bytes('A0000000031010'), 'children': None},
        {'tag': 0x50, 'length': 11, 'value': hex_to_bytes('56495341204445424954'), 'children': None},
        {'tag': 0x87, 'length': 1, 'value': hex_to_bytes('01'), 'children': None},
        {'tag': 0x9F38, 'length': 18, 'value': hex_to_bytes('9F66049F02069F03069F1A0295055F2A029A039C019F3704'), 'children': None},
        {'tag': 0x77, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x82, 'length': 2, 'value': hex_to_bytes('2000'), 'children': None},
            {'tag': 0x94, 'length': 8, 'value': hex_to_bytes('1801010110010300'), 'children': None},
            {'tag': 0x57, 'length': 19, 'value': hex_to_bytes('4075352610430073D28081210000029900000F'), 'children': None},
            {'tag': 0x5F34, 'length': 1, 'value': hex_to_bytes('01'), 'children': None},
            {'tag': 0x5F20, 'length': 22, 'value': hex_to_bytes('4175746F72697A61646F20436F6D2053656E6861'), 'children': None},
            {'tag': 0x9F10, 'length': 7, 'value': hex_to_bytes('06010A03A00000'), 'children': None},
            {'tag': 0x9F27, 'length': 1, 'value': hex_to_bytes('80'), 'children': None},
            {'tag': 0x9F36, 'length': 2, 'value': hex_to_bytes('0135'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('4075352610430073'), 'children': None},
            {'tag': 0x5F24, 'length': 3, 'value': hex_to_bytes('280830'), 'children': None},
            {'tag': 0x9F4A, 'length': 1, 'value': hex_to_bytes('82'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F32, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
            {'tag': 0x92, 'length': 37, 'value': hex_to_bytes('BCD6E756D0CDAB97CCE62DA65C35B6CD7C31C481271417AD18296D6198ADB574FB2BC82D'), 'children': None},
            {'tag': 0x8F, 'length': 1, 'value': hex_to_bytes('08'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x90, 'length': 128, 'value': hex_to_bytes('3C96F7658FBC29A202F19146BDE92166B0F6221BBCCB02E326710B9E229D16FAE9AD0C874C0685916E19F0E32693EE201BCE2359509A6D6572F8EC3FC373126B343F9CB8153D61B7EAB2D42DE19D56083185A03DD14C268D40DF0835C55EABFA38ED28BCE42CD0013DA94F800518B753C246EFFBA08FD2029BAD5DFCF0DAF07B7D801C465FFD252C70B92153B330D95DCA2FA1FAAE2D0168A4EA8B475CD805DC32AA964C17BFCD2CD5D0309AB0EA761B'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F46, 'length': 128, 'value': hex_to_bytes('28179F436D9C8120DFEEA093E1D61CA60B5CDF70C5B33244D05CB107A6CCC291E2BA5FB68E7D7003BBEDDAFF77BF9B7FE280C7C92DA5ABFD22CD3D80A04CF29B7EC50A1B3026BE6CAA5281FC9EB02429084BB174E6FAF65FC47A13AA37DEE4B649616A50FD91EAA19E5E5386CD10579DBBF045AA49A9FBF0D2222E8E59E532F3562B003DFAD458366E74A9D271E562B47C084EABD63F03522B2A76013F563E23BCEB8DFA7B3BFFD20748ECCBFD57E283'), 'children': None},
            {'tag': 0x9F47, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
            {'tag': 0x9F07, 'length': 2, 'value': hex_to_bytes('1920'), 'children': None},
            {'tag': 0x5F28, 'length': 2, 'value': hex_to_bytes('0100'), 'children': None},
            {'tag': 0x9F69, 'length': 7, 'value': hex_to_bytes('01000000000000'), 'children': None},
            {'tag': 0x5F25, 'length': 3, 'value': hex_to_bytes('220607'), 'children': None},
        ]},
    ]
    visa_state = {'bypass_level': 1, 'cdcvm_enabled': True}
    visa_expected = {
        '9F6C': '00',
        '9F17': '01',
        '9F10': '0110A00003220000000000000000000000FF',
        '95': '8000000000',
    }
    mc_tlvs = [
        {'tag': 0x84, 'length': 7, 'value': hex_to_bytes('A0000000041010'), 'children': None},
        {'tag': 0x50, 'length': 12, 'value': hex_to_bytes('4D434849502042617365203031'), 'children': None},
        {'tag': 0x77, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x82, 'length': 2, 'value': hex_to_bytes('5980'), 'children': None},
            {'tag': 0x94, 'length': 16, 'value': hex_to_bytes('0801010010010101180101001802020020010200'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F6C, 'length': 2, 'value': hex_to_bytes('0001'), 'children': None},
            {'tag': 0x9F62, 'length': 6, 'value': hex_to_bytes('000000380000'), 'children': None},
            {'tag': 0x9F63, 'length': 6, 'value': hex_to_bytes('00000000E0E0'), 'children': None},
            {'tag': 0x56, 'length': 51, 'value': hex_to_bytes('42353431333333303038393630313033345E455445432F504159504153535E3134313232303130303030303030303030303030303030303030303030'), 'children': None},
            {'tag': 0x9F64, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
            {'tag': 0x9F65, 'length': 2, 'value': hex_to_bytes('000E'), 'children': None},
            {'tag': 0x9F66, 'length': 2, 'value': hex_to_bytes('0E70'), 'children': None},
            {'tag': 0x9F6B, 'length': 19, 'value': hex_to_bytes('5574500005645852D27062011232999000150F'), 'children': None},
            {'tag': 0x9F67, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x57, 'length': 19, 'value': hex_to_bytes('5392260213123719D28081210000078500000F'), 'children': None},
            {'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('5392260213123719'), 'children': None},
            {'tag': 0x5F20, 'length': 13, 'value': hex_to_bytes('455445432F50415950415353'), 'children': None},
            {'tag': 0x5F24, 'length': 3, 'value': hex_to_bytes('280830'), 'children': None},
            {'tag': 0x5F25, 'length': 3, 'value': hex_to_bytes('040101'), 'children': None},
            {'tag': 0x5F28, 'length': 2, 'value': hex_to_bytes('0056'), 'children': None},
            {'tag': 0x5F34, 'length': 1, 'value': hex_to_bytes('01'), 'children': None},
            {'tag': 0x8C, 'length': 22, 'value': hex_to_bytes('9F02069F03069F1A0295055F2A029A039C019F37049F35019F45029F4C089F3403'), 'children': None},
            {'tag': 0x8D, 'length': 12, 'value': hex_to_bytes('910A8A0295059F37049F4C08'), 'children': None},
            {'tag': 0x8E, 'length': 10, 'value': hex_to_bytes('00000000000000005E031F03'), 'children': None},
            {'tag': 0x9F07, 'length': 2, 'value': hex_to_bytes('FF00'), 'children': None},
            {'tag': 0x9F08, 'length': 2, 'value': hex_to_bytes('0002'), 'children': None},
            {'tag': 0x9F0D, 'length': 5, 'value': hex_to_bytes('0000000000'), 'children': None},
            {'tag': 0x9F0E, 'length': 5, 'value': hex_to_bytes('0000000000'), 'children': None},
            {'tag': 0x9F0F, 'length': 5, 'value': hex_to_bytes('0000000000'), 'children': None},
            {'tag': 0x9F42, 'length': 2, 'value': hex_to_bytes('0978'), 'children': None},
            {'tag': 0x9F4A, 'length': 1, 'value': hex_to_bytes('82'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x8F, 'length': 1, 'value': hex_to_bytes('FA'), 'children': None},
            {'tag': 0x9F32, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
            {'tag': 0x92, 'length': 4, 'value': hex_to_bytes('D3524107'), 'children': None},
            {'tag': 0x90, 'length': 128, 'value': hex_to_bytes('1889B997E6FCE84B4AE7AB87431CBDB3DF8C1D5A55A7F60D2959AF3A5104E7588317ED74086668CF1A054784F7493C6D747FA796EC14D333A68EC7E00862959A0BD0F0482080B71AC1B7625B1B8B1F35A6691999BA78F592E23F95E99609D108CF1C0E308A8BF64FBDE837D3CE138A50DC50AF4B41EE53D98A11B6A81DDD44CC430C1EF3BB9D1D75A02FAA9C814AFC58'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x93, 'length': 91, 'value': hex_to_bytes('0EE21A7C4546752CDA0110DA8BA5A8BBD96A06D609105AB06DFE2510DBA479A237D8E594EA490B809557A55C6E97A49A7467D2A1F94B17D44EE82FDF8DC46A0D03F583851507A5CD375607123763AFC6320136DE415C40027F9CB80DE992307872B490640BCBFA7314FFCFAE8E2B758E'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F47, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
            {'tag': 0x9F48, 'length': 25, 'value': hex_to_bytes('0000000000000006600000000000000000000000000000000055'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F46, 'length': 91, 'value': hex_to_bytes('382A67DA4DF1B65336FCA96CA6981D87C6DD8FCF730ABB0E838CD5433727255B51F343ED6ADD72A278B10AF093B2EB9450ED91E5D4D388C64280F0619FA213672156097E31484BE52ADAB25F16ABFD1F872CB01F4207E2F1F1AAFD8FF48E5FAA0ACAEB4C080934C987A4D51DA62E208A'), 'children': None},
        ]},
        {'tag': 0x77, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F27, 'length': 1, 'value': hex_to_bytes('00'), 'children': None},
            {'tag': 0x9F36, 'length': 2, 'value': hex_to_bytes('0001'), 'children': None},
            {'tag': 0x9F10, 'length': 16, 'value': hex_to_bytes('0110800009240000010200000000000000FF'), 'children': None},
        ]},
    ]
    mc_state = {'bypass_level': 2, 'cdcvm_enabled': False}
    mc_expected = {
        '9F6C': '01',
        '9F34': '000000',
        '95': '0000000000',
    }
    card_tlvs = [
        {'tag': 0x84, 'length': 7, 'value': hex_to_bytes('A0000000041010'), 'children': None},
        {'tag': 0x50, 'length': 16, 'value': hex_to_bytes('4445424954204D415354455243415244'), 'children': None},
        {'tag': 0x9F12, 'length': 16, 'value': hex_to_bytes('4465626974204D617374657243617264'), 'children': None},
        {'tag': 0x87, 'length': 1, 'value': hex_to_bytes('01'), 'children': None},
        {'tag': 0x9F11, 'length': 1, 'value': hex_to_bytes('01'), 'children': None},
        {'tag': 0x5F2D, 'length': 4, 'value': hex_to_bytes('6465656E'), 'children': None},
        {'tag': 0x77, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x82, 'length': 2, 'value': hex_to_bytes('3900'), 'children': None},
            {'tag': 0x94, 'length': 8, 'value': hex_to_bytes('1801020120020400'), 'children': None},
        ]},
        {'tag': 0x9F17, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
        {'tag': 0x9F4F, 'length': 26, 'value': hex_to_bytes('9F27019F02065F2A029A039F36029F5206DF3E019F21039F7C14'), 'children': None},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F42, 'length': 2, 'value': hex_to_bytes('0978'), 'children': None},
            {'tag': 0x5F25, 'length': 3, 'value': hex_to_bytes('240901'), 'children': None},
            {'tag': 0x5F24, 'length': 3, 'value': hex_to_bytes('290930'), 'children': None},
            {'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('5355900370981954'), 'children': None},
            {'tag': 0x5F34, 'length': 1, 'value': hex_to_bytes('02'), 'children': None},
            {'tag': 0x8C, 'length': 42, 'value': hex_to_bytes('9F02069F03069F1A0295055F2A029A039C019F37049F35019F45029F4C089F34039F21039F7C149F1D08'), 'children': None},
            {'tag': 0x8D, 'length': 18, 'value': hex_to_bytes('910A8A0295059F37049F4C089F02069F0306'), 'children': None},
            {'tag': 0x8E, 'length': 14, 'value': hex_to_bytes('000000000000000002031E031F03'), 'children': None},
            {'tag': 0x9F07, 'length': 2, 'value': hex_to_bytes('FFC0'), 'children': None},
            {'tag': 0x9F0D, 'length': 5, 'value': hex_to_bytes('B450840000'), 'children': None},
            {'tag': 0x9F0E, 'length': 5, 'value': hex_to_bytes('0000000000'), 'children': None},
            {'tag': 0x9F0F, 'length': 5, 'value': hex_to_bytes('B470848000'), 'children': None},
            {'tag': 0x9F4A, 'length': 1, 'value': hex_to_bytes('82'), 'children': None},
            {'tag': 0x5F28, 'length': 2, 'value': hex_to_bytes('0280'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F08, 'length': 2, 'value': hex_to_bytes('0002'), 'children': None},
            {'tag': 0x57, 'length': 19, 'value': hex_to_bytes('5355900370981954D29092011000000001190F'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F42, 'length': 2, 'value': hex_to_bytes('0978'), 'children': None},
            {'tag': 0x5F25, 'length': 3, 'value': hex_to_bytes('240901'), 'children': None},
            {'tag': 0x5F24, 'length': 3, 'value': hex_to_bytes('290930'), 'children': None},
            {'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('5355900370981954'), 'children': None},
            {'tag': 0x5F34, 'length': 1, 'value': hex_to_bytes('02'), 'children': None},
            {'tag': 0x8C, 'length': 42, 'value': hex_to_bytes('9F02069F03069F1A0295055F2A029A039C019F37049F35019F45029F4C089F34039F21039F7C149F1D08'), 'children': None},
            {'tag': 0x8D, 'length': 18, 'value': hex_to_bytes('910A8A0295059F37049F4C089F02069F0306'), 'children': None},
            {'tag': 0x8E, 'length': 18, 'value': hex_to_bytes('00000000000000004203440341031E031F03'), 'children': None},
            {'tag': 0x9F07, 'length': 2, 'value': hex_to_bytes('FFC0'), 'children': None},
            {'tag': 0x9F0D, 'length': 5, 'value': hex_to_bytes('BC50BC8800'), 'children': None},
            {'tag': 0x9F0E, 'length': 5, 'value': hex_to_bytes('0000000000'), 'children': None},
            {'tag': 0x9F0F, 'length': 5, 'value': hex_to_bytes('BC70BC9800'), 'children': None},
            {'tag': 0x9F4A, 'length': 1, 'value': hex_to_bytes('82'), 'children': None},
            {'tag': 0x5F28, 'length': 2, 'value': hex_to_bytes('0280'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F08, 'length': 2, 'value': hex_to_bytes('0002'), 'children': None},
            {'tag': 0x5F20, 'length': 16, 'value': hex_to_bytes('4F474E59414E2F4348414B414B524F56'), 'children': None},
            {'tag': 0x9F49, 'length': 3, 'value': hex_to_bytes('9F3704'), 'children': None},
            {'tag': 0x57, 'length': 19, 'value': hex_to_bytes('5355900370981954D29092011000000001190F'), 'children': None},
            {'tag': 0x5F30, 'length': 2, 'value': hex_to_bytes('0201'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F46, 'length': 176, 'value': hex_to_bytes('52613D723C888C94F65E49B516DBE00E4FC3578D48FAB2E3DADFC822970DE9B9EB219AB001560A0092B1D3C44666AF500AEB2D07F95BB3CDCCD2084024AB3720DCA6BD54F4850B0EEA38101AE124A97632AA4C17846D59F775A7C42DB841DFEDEFA1C0C7F6125F093047B17CA8CEAE9DA7B9397DDBC908FF127218F0AF6A86FD3D3330049F26FCAB251AE0C0F6349F660C626EF6C3338FC0B1EFCAE5BCA73B1729EAF12801E733073F07FD965A262B27'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F47, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
            {'tag': 0x9F48, 'length': 42, 'value': hex_to_bytes('DC52FA7CDAEECA400FA5961048740E2AC203A4F222C037BF26D897BCD4A78488C150E2376C01655B125D'), 'children': None},
            {'tag': 0x8F, 'length': 1, 'value': hex_to_bytes('06'), 'children': None},
            {'tag': 0x9F32, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x90, 'length': 248, 'value': hex_to_bytes('A531F7595B2FD962F03BC3CFD6A28BFBBF269AAF590F6A0835EF002F4BD5DEEF3041A2EED95B2E317EDA414B0851D970C9796B84F0362B8AA46EC667DBCE40BFCA8D3D2D978EA6592B127EE3163D411226A05D1483231047FDF5017E53ACFD9FC76644CA7AD88EB7A8EF1A4C05965A50075EF3EE6471223A09E34C6C018CCC032E70615FC166291EC833D41B492F2AABDF38D918783DE9A9C795D6192C234B9FAF0F558991DB7D4466B6D3DA56694B6BA18199E50F3508AB4EEA9CAA54763AD728317DE1B06A068DEAF0A387E24B7C11EECA81CC4C545A09D88AD34900F98C9FC1B67833F17DE9AA119020E3D677B4B3FE59FDC3DBa3B945'), 'children': None},
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F46, 'length': 176, 'value': hex_to_bytes('58C046705E38F9741411629DB92CAA16DA699FDBA0075439582822C5957DC5B76956DFAB140D282AAF30C5580DC391C96C3ACD4A46CB833A51ACE4D71C97F8EA85B75727CD68B4A093E0F6830581686D1286C6EF36F4BADF13C8945A9DBC3042043A5A73808BA92005C898FF355E465240DE1184947F1C0A5CBC45C19EDACD21FEC0246BEF6922C5FC0C7C20E8DD0FBFF492BDA7B83BC2620228CA7F464DAB747D590613384D5A3E150ECD814AC32D07'), 'children': None},
        ]},
        {'tag': 0x9F7F, 'length': 42, 'value': hex_to_bytes('4790D3214700000000003304056631208968000000000000000009094232001819620000000000000000'), 'children': None},
    ]
    card_state = {'bypass_level': 2, 'cdcvm_enabled': False}
    card_expected = {
        '9F6C': '01',
        '9F34': '000000',
        '95': '0000000000',
    }
    mc_loaded_tlvs = []
    visa1_loaded_tlvs = []
    test_cases = [
        ('Visa_CDCVM', visa_tlvs, visa_state, visa_expected),
        ('MC_NoCVM', mc_tlvs, mc_state, mc_expected),
        ('Mastercard_Debit_Cardz', card_tlvs, card_state, card_expected),
        ('MC_XML_Loaded', mc_loaded_tlvs, {'bypass_level': 1, 'cdcvm_enabled': True}, {'9F6C': '00', '9F17': '01', '9F10': '0110A00003220000000000000000000000FF', '95': '8000000000'}),
        ('Visa1_XML_Loaded', visa1_loaded_tlvs, {'bypass_level': 1, 'cdcvm_enabled': True}, {'9F6C': '00', '9F17': '01', '9F10': '0110A00003220000000000000000000000FF', '95': '8000000000'}),
        ('Visa_ATM', visa_tlvs + [{'tag': 0x9F35, 'length': 1, 'value': hex_to_bytes('21'), 'children': None}], {'bypass_level': 1, 'cdcvm_enabled': True}, {
            '9F35': '21',
            '9F33': 'E0F0C8',
            '9F17': '01',
        }),
        ('MC_PIN_Required', mc_tlvs + [{'tag': 0x9F6C, 'length': 2, 'value': hex_to_bytes('0040'), 'children': None}], {'bypass_level': 1, 'cdcvm_enabled': True}, {
            '9F6C': '00',
            '9F34': '020000',
            '95': '8000008000',
        }),
        ('Visa_UDK_ARQC', visa_tlvs + [{'tag': 0x9F37, 'length': 4, 'value': os.urandom(4), 'children': None}], {'bypass_level': 1, 'cdcvm_enabled': True}, {
            '9F26': lambda tlv: len(tlv['value']) == 8,
            '9F17': '01',
        }),
        ('Signature_Bypass', visa_tlvs, {'bypass_level': 3}, {
            '9F45': lambda tlv: len(tlv['value']) == 256,
            '9F34': '010000',
        }),
        ('AMEX_Detection', [{'tag': 0x84, 'length': 6, 'value': hex_to_bytes('A0000000250100'), 'children': None}, {'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('3741234567890123'), 'children': None}], {'bypass_level': 1}, {
            '9F6C': '00',
            '9F10': '0110A00007220000000000000000000000FF',
        }),
        ('Issuer_Currency', visa_tlvs, {'bypass_level': 1}, {
            '5F2A': '0100',
            '9F1A': '0100',
        }),
        ('POS_Terminal', mc_tlvs + [{'tag': 0x9F35, 'length': 1, 'value': hex_to_bytes('22'), 'children': None}], {'bypass_level': 1}, {
            '9F33': 'E0F8C8',
            '9F35': '22',
        }),
        ('Generic_Bypass', [{'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('9999999999999999'), 'children': None}], {'bypass_level': 1}, {
            '9F6C': '00',
            '9F10': '0110A00099220000000000000000000000FF',
        }),
    ]
    return test_cases
  
def print_logger(msg):
    print(msg)
    sys.stdout.flush()
    logging.info(msg)
def generate_testsuitelog(results):
    logging.info("Test Suite Results:")
    for test_id, passed in results:
        status = "PASSED" if passed else "FAILED"
        logging.info(f"Test {test_id}: {status}")
          
if __name__ == "__main__":
    server_thread = threading.Thread(target=run_server)
    server_thread.daemon = True
    server_thread.start()
    time.sleep(1)
    test_cases = get_test_cases()
    results = run_client(test_cases)
    generate_testlog(results)
    log_with_time(print_logger, "Test Suite Summary:")
    for test_id, passed in results:
        status = "PASSED" if passed else "FAILED"
        log_with_time(print_logger, f"Test {test_id}: {status}")