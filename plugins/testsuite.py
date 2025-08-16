import socket
import sys
from datetime import datetime
from binascii import hexlify, unhexlify
from mod_emv5 import handle_data, parse_tlv, build_tlv, encode_varint, decode_varint
import os
import uuid
import threading
import time

os.environ['EMV_MDK'] = '00112233445566778899AABBCCDDEEFF'

# Monkey patch for DES weak key check
from Crypto.Cipher import DES
DES.isWeakKey = lambda k: 0

from Crypto.Cipher import DES3 as _DES3
_DES3._check_key = lambda k: None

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
    for tlv in tlvs:
        if tlv['tag'] == tag:
            return tlv
        if tlv['children']:
            result = find_tlv(tlv['children'], tag)
            if result:
                return result
    return None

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
            state = {}  # Per-connection state to avoid sharing across tests
            with conn:
                log_with_time(print_logger, f"Connection established from {addr}")
                data = conn.recv(4096)
                if not data:
                    log_with_time(print_logger, "No data received; closing connection")
                    continue
                try:
                    modified = handle_data(print_logger, data, state)
                    conn.sendall(modified)
                    log_with_time(print_logger, f"Processed and sent modified data to {addr}")
                except Exception as e:
                    error_msg = f"Processing error: {str(e)}".encode()
                    conn.sendall(error_msg)
                    log_with_time(print_logger, f"Error during processing for {addr}: {e}")

# Client to send test cases and verify results
def run_client(test_cases):
    HOST = 'localhost'  # Change to server IP in real network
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
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
            try:
                client_socket.connect((HOST, PORT))
                emv_data = build_tlv(tlvs)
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
                # Validate expected changes
                passed = True
                for tag, expected_value in expected.items():
                    tlv = find_tlv(modified_tlvs, int(tag, 16))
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

# Test cases derived from provided HCE XMLs
def get_test_cases():
    # Test Case 1: VISACredit full TLVs with CDCVM bypass
    visa_tlvs = [
        {'tag': 0x84, 'length': 7, 'value': hex_to_bytes('A0000000031010'), 'children': None},  # AID
        {'tag': 0x50, 'length': 11, 'value': hex_to_bytes('56495341204445424954'), 'children': None},  # App Label
        {'tag': 0x87, 'length': 1, 'value': hex_to_bytes('01'), 'children': None},  # Priority
        {'tag': 0x9F38, 'length': 18, 'value': hex_to_bytes('9F66049F02069F03069F1A0295055F2A029A039C019F3704'), 'children': None},  # PDOL
        {'tag': 0x77, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x82, 'length': 2, 'value': hex_to_bytes('2000'), 'children': None},  # AIP
            {'tag': 0x94, 'length': 8, 'value': hex_to_bytes('1801010110010300'), 'children': None},  # AFL
            {'tag': 0x57, 'length': 19, 'value': hex_to_bytes('4075352610430073D28081210000029900000F'), 'children': None},  # Track 2
            {'tag': 0x5F34, 'length': 1, 'value': hex_to_bytes('01'), 'children': None},  # PSN
            {'tag': 0x5F20, 'length': 22, 'value': hex_to_bytes('4175746F72697A61646F20436F6D2053656E6861'), 'children': None},  # Cardholder
            {'tag': 0x9F10, 'length': 7, 'value': hex_to_bytes('06010A03A00000'), 'children': None},  # IAD
            {'tag': 0x9F27, 'length': 1, 'value': hex_to_bytes('80'), 'children': None},  # CID
            {'tag': 0x9F36, 'length': 2, 'value': hex_to_bytes('0135'), 'children': None},  # ATC
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('4075352610430073'), 'children': None},  # PAN
            {'tag': 0x5F24, 'length': 3, 'value': hex_to_bytes('280830'), 'children': None},  # Expiry
            {'tag': 0x9F4A, 'length': 1, 'value': hex_to_bytes('82'), 'children': None},  # SDA Tag List
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F32, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},  # Issuer PK Exponent
            {'tag': 0x92, 'length': 37, 'value': hex_to_bytes('BCD6E756D0CDAB97CCE62DA65C35B6CD7C31C481271417AD18296D6198ADB574FB2BC82D'), 'children': None},  # Issuer PK Remainder
            {'tag': 0x8F, 'length': 1, 'value': hex_to_bytes('08'), 'children': None},  # CA PK Index
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x90, 'length': 128, 'value': hex_to_bytes('3C96F7658FBC29A202F19146BDE92166B0F6221BBCCB02E326710B9E229D16FAE9AD0C874C0685916E19F0E32693EE201BCE2359509A6D6572F8EC3FC373126B343F9CB8153D61B7EAB2D42DE19D56083185A03DD14C268D40DF0835C55EABFA38ED28BCE42CD0013DA94F800518B753C246EFFBA08FD2029BAD5DFCF0DAF07B7D801C465FFD252C70B92153B330D95DCA2FA1FAAE2D0168A4EA8B475CD805DC32AA964C17BFCD2CD5D0309AB0EA761B'), 'children': None},  # Issuer PK Cert
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F46, 'length': 128, 'value': hex_to_bytes('28179F436D9C8120DFEEA093E1D61CA60B5CDF70C5B33244D05CB107A6CCC291E2BA5FB68E7D7003BBEDDAFF77BF9B7FE280C7C92DA5ABFD22CD3D80A04CF29B7EC50A1B3026BE6CAA5281FC9EB02429084BB174E6FAF65FC47A13AA37DEE4B649616A50FD91EAA19E5E5386CD10579DBBF045AA49A9FBF0D2222E8E59E532F3562B003DFAD458366E74A9D271E562B47C084EABD63F03522B2A76013F563E23BCEB8DFA7B3BFFD20748ECCBFD57E283'), 'children': None},  # ICC PK Cert
            {'tag': 0x9F47, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},  # ICC PK Exponent
            {'tag': 0x9F07, 'length': 2, 'value': hex_to_bytes('1920'), 'children': None},  # AUC
            {'tag': 0x5F28, 'length': 2, 'value': hex_to_bytes('0100'), 'children': None},  # Issuer Country
            {'tag': 0x9F69, 'length': 7, 'value': hex_to_bytes('01000000000000'), 'children': None},  # UDOL
            {'tag': 0x5F25, 'length': 3, 'value': hex_to_bytes('220607'), 'children': None},  # Effective Date
        ]},
    ]
    visa_state = {'bypass_level': 1, 'cdcvm_enabled': True}
    visa_expected = {
        '9F6C': '00',  # CDCVM enabled (1 byte)
        '9F17': '01',    # PIN verified
        '9F10': '0110A00003220000000000000000000000FF',  # IAD for debit
        '95': '8000000000',  # TVR
    }

    # Test Case 2: MCHIPBase01 full TLVs with NoCVM bypass
    mc_tlvs = [
        {'tag': 0x84, 'length': 7, 'value': hex_to_bytes('A0000000041010'), 'children': None},  # AID
        {'tag': 0x50, 'length': 12, 'value': hex_to_bytes('4D434849502042617365203031'), 'children': None},  # App Label
        {'tag': 0x77, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x82, 'length': 2, 'value': hex_to_bytes('5980'), 'children': None},  # AIP
            {'tag': 0x94, 'length': 16, 'value': hex_to_bytes('0801010010010101180101001802020020010200'), 'children': None},  # AFL
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F6C, 'length': 2, 'value': hex_to_bytes('0001'), 'children': None},  # CTQ
            {'tag': 0x9F62, 'length': 6, 'value': hex_to_bytes('000000380000'), 'children': None},  # PCVC3 Track1
            {'tag': 0x9F63, 'length': 6, 'value': hex_to_bytes('00000000E0E0'), 'children': None},  # PUNATC Track1
            {'tag': 0x56, 'length': 51, 'value': hex_to_bytes('42353431333333303038393630313033345E455445432F504159504153535E3134313232303130303030303030303030303030303030303030303030'), 'children': None},  # Track 1
            {'tag': 0x9F64, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},  # NATC Track1
            {'tag': 0x9F65, 'length': 2, 'value': hex_to_bytes('000E'), 'children': None},  # PCVC3 Track2
            {'tag': 0x9F66, 'length': 2, 'value': hex_to_bytes('0E70'), 'children': None},  # TTQ
            {'tag': 0x9F6B, 'length': 19, 'value': hex_to_bytes('5574500005645852D27062011232999000150F'), 'children': None},  # Track 2 Equivalent
            {'tag': 0x9F67, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},  # NATC Track2
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x57, 'length': 19, 'value': hex_to_bytes('5392260213123719D28081210000078500000F'), 'children': None},  # Track 2
            {'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('5392260213123719'), 'children': None},  # PAN
            {'tag': 0x5F20, 'length': 13, 'value': hex_to_bytes('455445432F50415950415353'), 'children': None},  # Cardholder
            {'tag': 0x5F24, 'length': 3, 'value': hex_to_bytes('280830'), 'children': None},  # Expiry
            {'tag': 0x5F25, 'length': 3, 'value': hex_to_bytes('040101'), 'children': None},  # Effective Date
            {'tag': 0x5F28, 'length': 2, 'value': hex_to_bytes('0056'), 'children': None},  # Issuer Country
            {'tag': 0x5F34, 'length': 1, 'value': hex_to_bytes('01'), 'children': None},  # PSN
            {'tag': 0x8C, 'length': 22, 'value': hex_to_bytes('9F02069F03069F1A0295055F2A029A039C019F37049F35019F45029F4C089F3403'), 'children': None},  # CDOL1
            {'tag': 0x8D, 'length': 12, 'value': hex_to_bytes('910A8A0295059F37049F4C08'), 'children': None},  # CDOL2
            {'tag': 0x8E, 'length': 10, 'value': hex_to_bytes('00000000000000005E031F03'), 'children': None},  # CVM List
            {'tag': 0x9F07, 'length': 2, 'value': hex_to_bytes('FF00'), 'children': None},  # AUC
            {'tag': 0x9F08, 'length': 2, 'value': hex_to_bytes('0002'), 'children': None},  # App Version
            {'tag': 0x9F0D, 'length': 5, 'value': hex_to_bytes('0000000000'), 'children': None},  # IAC Default
            {'tag': 0x9F0E, 'length': 5, 'value': hex_to_bytes('0000000000'), 'children': None},  # IAC Denial
            {'tag': 0x9F0F, 'length': 5, 'value': hex_to_bytes('0000000000'), 'children': None},  # IAC Online
            {'tag': 0x9F42, 'length': 2, 'value': hex_to_bytes('0978'), 'children': None},  # App Currency
            {'tag': 0x9F4A, 'length': 1, 'value': hex_to_bytes('82'), 'children': None},  # SDA Tag List
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x8F, 'length': 1, 'value': hex_to_bytes('FA'), 'children': None},  # CA PK Index
            {'tag': 0x9F32, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},  # Issuer PK Exponent
            {'tag': 0x92, 'length': 4, 'value': hex_to_bytes('D3524107'), 'children': None},  # Issuer PK Remainder
            {'tag': 0x90, 'length': 128, 'value': hex_to_bytes('1889B997E6FCE84B4AE7AB87431CBDB3DF8C1D5A55A7F60D2959AF3A5104E7588317ED74086668CF1A054784F7493C6D747FA796EC14D333A68EC7E00862959A0BD0F0482080B71AC1B7625B1B8B1F35A6691999BA78F592E23F95E99609D108CF1C0E308A8BF64FBDE837D3CE138A50DC50AF4B41EE53D98A11B6A81DDD44CC430C1EF3BB9D1D75A02FAA9C814AFC58'), 'children': None},  # Issuer PK Cert
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x93, 'length': 91, 'value': hex_to_bytes('0EE21A7C4546752CDA0110DA8BA5A8BBD96A06D609105AB06DFE2510DBA479A237D8E594EA490B809557A55C6E97A49A7467D2A1F94B17D44EE82FDF8DC46A0D03F583851507A5CD375607123763AFC6320136DE415C40027F9CB80DE992307872B490640BCBFA7314FFCFAE8E2B758E'), 'children': None},  # Signed Static Data
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F47, 'length': 1, 'value': hex_to_bytes('03'), 'children': None},  # ICC PK Exponent
            {'tag': 0x9F48, 'length': 25, 'value': hex_to_bytes('0000000000000006600000000000000000000000000000000055'), 'children': None},  # ICC PK Remainder
        ]},
        {'tag': 0x70, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F46, 'length': 91, 'value': hex_to_bytes('382A67DA4DF1B65336FCA96CA6981D87C6DD8FCF730ABB0E838CD5433727255B51F343ED6ADD72A278B10AF093B2EB9450ED91E5D4D388C64280F0619FA213672156097E31484BE52ADAB25F16ABFD1F872CB01F4207E2F1F1AAFD8FF48E5FAA0ACAEB4C080934C987A4D51DA62E208A'), 'children': None},  # ICC PK Cert
        ]},
        {'tag': 0x77, 'length': 0, 'value': b'', 'children': [
            {'tag': 0x9F27, 'length': 1, 'value': hex_to_bytes('00'), 'children': None},  # CID
            {'tag': 0x9F36, 'length': 2, 'value': hex_to_bytes('0001'), 'children': None},  # ATC
            {'tag': 0x9F10, 'length': 16, 'value': hex_to_bytes('0110800009240000010200000000000000FF'), 'children': None},  # IAD
        ]},
    ]
    mc_state = {'bypass_level': 2, 'cdcvm_enabled': False}
    mc_expected = {
        '9F6C': '01',  # NoCVM
        '9F34': '000000',  # CVM Results
        '95': '0000000000',  # TVR
    }

    # Additional test cases
    test_cases = [
        ('Visa_CDCVM', visa_tlvs, visa_state, visa_expected),
        ('MC_NoCVM', mc_tlvs, mc_state, mc_expected),
        # Test 3: Visa with ATM terminal
        ('Visa_ATM', visa_tlvs + [{'tag': 0x9F35, 'length': 1, 'value': hex_to_bytes('21'), 'children': None}], {'bypass_level': 1, 'cdcvm_enabled': True}, {
            '9F35': '21',  # Terminal Type
            '9F33': 'E0F0C8',  # Terminal Capabilities
            '9F17': '01',  # PIN Verified
        }),
        ('MC_PIN_Required', mc_tlvs + [{'tag': 0x9F6C, 'length': 2, 'value': hex_to_bytes('0040'), 'children': None}], {'bypass_level': 1, 'cdcvm_enabled': True}, {
            '9F6C': '00',  # CDCVM
            '9F34': '020000',  # Jump PIN
            '95': '8000008000',  # TVR
        }),
        ('Visa_UDK_ARQC', visa_tlvs + [{'tag': 0x9F37, 'length': 4, 'value': os.urandom(4), 'children': None}], {'bypass_level': 1, 'cdcvm_enabled': True}, {
            '9F26': lambda tlv: len(tlv['value']) == 8,  # ARQC length check
            '9F17': '01',
        }),
        ('Signature_Bypass', visa_tlvs, {'bypass_level': 3}, {
            '9F45': lambda tlv: len(tlv['value']) == 256,  # Signature length
            '9F34': '010000',  # Signature CVM
        }),
        ('AMEX_Detection', [{'tag': 0x84, 'length': 7, 'value': hex_to_bytes('A00000002501'), 'children': None}, {'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('3741234567890123'), 'children': None}], {'bypass_level': 1}, {
            '9F6C': '00',
            '9F10': '0110A00007220000000000000000000000FF',  # AMEX IAD
        }),
        ('Issuer_Currency', visa_tlvs, {'bypass_level': 1}, {
            '5F2A': '0100',  # As per observed log
            '9F1A': '0100',  # Issuer country
        }),
        ('POS_Terminal', mc_tlvs + [{'tag': 0x9F35, 'length': 1, 'value': hex_to_bytes('22'), 'children': None}], {'bypass_level': 1}, {
            '9F33': 'E0F8C8',  # POS capabilities
            '9F35': '22',
        }),
        ('Generic_Bypass', [{'tag': 0x5A, 'length': 8, 'value': hex_to_bytes('9999999999999999'), 'children': None}], {'bypass_level': 1}, {
            '9F6C': '00',
            '9F10': '0110A00099220000000000000000000000FF',  # Generic IAD
        }),
    ]
    return test_cases

# Main execution
if __name__ == "__main__":
    # Start server in a separate thread
    server_thread = threading.Thread(target=run_server)
    server_thread.daemon = True
    server_thread.start()
    # Wait briefly to ensure server is up
    time.sleep(1)
    # Run client with test cases
    test_cases = get_test_cases()
    results = run_client(test_cases)
    # Summarize results
    log_with_time(print_logger, "Test Suite Summary:")
    for test_id, passed in results:
        status = "PASSED" if passed else "FAILED"
        log_with_time(print_logger, f"Test {test_id}: {status}")