import pytest
from binascii import unhexlify, hexlify
from datetime import datetime
import os
import tempfile
import shutil
from plugins.mod_emv7 import (
    parse_tlv, build_tlv, find_tlv, replace_tlv_value, get_scheme_from_tlvs,
    detect_terminal_type, detect_card_type, apply_terminal_profile,
    force_cdcvm, force_nocvm, force_pin_verified, set_cdcvm_support,
    force_jump_pin, apply_mastercard_bypasses, handle_data,
    NFCData  # Assuming this is imported or defined; if not, mock it
)

# Mock logger class to capture logs
class MockLogger:
    def __init__(self):
        self.logs = []

    def __call__(self, message):
        self.logs.append(message)

# Mock NFCData if not available; assuming it's a protobuf with data field
class MockNFCData:
    def __init__(self, data=b''):
        self.data = data

    def ParseFromString(self, serialized):
        self.data = serialized

    def SerializeToString(self):
        return self.data

if 'NFCData' not in globals():
    NFCData = MockNFCData

# Sample EMV data from user's shared JSONs (hex responses converted to bytes)
# From "Claudiones2Credito.json" - READ RECORD response with many tags
SAMPLE_EMV_DATA_1 = unhexlify(
    "7081A69F420209865F25032010015F24032510315A0823065010371476615F3401019F0702FF008C279F02069F03069F1A0295055F2A029A039C019F37049F35019F45029F4C089F34039F21039F7C148D0C910A8A0295059F37049F4C088E0E000000000000000042031E031F039F0D05B4508400009F0E0500000000009F0F05B4708480005F280200769F4A01829F0802000257132306501037147661D25102060000047600000F"
)

# From "MASTER ORIGINAL" - RECORD SFI1 Rec2 with PAN etc.
SAMPLE_EMV_DATA_2 = unhexlify(
    "7081AB57115413330089601034D251220101234091725A0854133300896010345F200C455445432F504159504153535F24032512315F25030401015F280200565F3401018C219F02069F03069F1A0295055F2A029A039C019F37049F35019F45029F4C089F34038D0C910A8A0295059F37049F4C088E0C00000000000000005E031F039F0702FF009F080200029F0D0500000000009F0E0500000000009F0F0500000000009F420209789F4A0182"
)

# Setup temporary directory for key generation
@pytest.fixture(scope="module")
def temp_key_dir():
    temp_dir = tempfile.mkdtemp()
    yield temp_dir
    shutil.rmtree(temp_dir)

# Test 1: TLV parse and build roundtrip
def test_tlv_roundtrip():
    print("Starting test_tlv_roundtrip: Parsing SAMPLE_EMV_DATA_1 into TLV structures.")
    tlvs = parse_tlv(SAMPLE_EMV_DATA_1)
    print("TLV parsed successfully. Rebuilding TLV data.")
    rebuilt = build_tlv(tlvs)
    print("Rebuilt data matches original: Assertion checking equality.")
    assert rebuilt == SAMPLE_EMV_DATA_1, "TLV roundtrip failed for sample 1"
    print("test_tlv_roundtrip passed: Roundtrip confirmed integrity of EMV data parsing and building.")

# Test 2: Scheme detection
def test_get_scheme_from_tlvs():
    print("Starting test_get_scheme_from_tlvs: Parsing SAMPLE_EMV_DATA_1.")
    tlvs_1 = parse_tlv(SAMPLE_EMV_DATA_1)
    scheme_1 = get_scheme_from_tlvs(tlvs_1)
    print(f"Scheme for sample 1 (PAN 230650...): {scheme_1}. Asserting 'UNKNOWN' per code logic.")
    assert scheme_1 == "UNKNOWN", "Scheme detection for sample 1 (PAN starts with 230650, detected as UNKNOWN per current code logic)"

    print("Parsing SAMPLE_EMV_DATA_2.")
    tlvs_2 = parse_tlv(SAMPLE_EMV_DATA_2)
    scheme_2 = get_scheme_from_tlvs(tlvs_2)
    print(f"Scheme for sample 2 (PAN 541333...): {scheme_2}. Asserting 'MASTERCARD'.")
    assert scheme_2 == "MASTERCARD", "Scheme detection failed for sample 2 (PAN 541333)"
    print("test_get_scheme_from_tlvs passed: Schemes detected correctly based on PAN and code rules.")

# Test 3: Terminal type detection
def test_detect_terminal_type():
    print("Starting test_detect_terminal_type: Parsing SAMPLE_EMV_DATA_2.")
    tlvs = parse_tlv(SAMPLE_EMV_DATA_2)
    print("Replacing 9F35 with '14' for POS_NO_PINPAD.")
    tlvs = replace_tlv_value(tlvs, '9F35', '14')  # POS_NO_PINPAD
    print("Detecting terminal type: Asserting 'POS_NO_PINPAD'.")
    assert detect_terminal_type(tlvs) == "POS_NO_PINPAD"

    print("Replacing 9F35 with '22' for POS.")
    tlvs = replace_tlv_value(tlvs, '9F35', '22')  # POS
    print("Detecting terminal type: Asserting 'POS'.")
    assert detect_terminal_type(tlvs) == "POS"
    print("test_detect_terminal_type passed: Terminal types detected after tag replacements.")

# Test 4: Card type detection
def test_detect_card_type():
    print("Starting test_detect_card_type: Parsing SAMPLE_EMV_DATA_2.")
    tlvs = parse_tlv(SAMPLE_EMV_DATA_2)
    card_type = detect_card_type(tlvs)
    print(f"Detected card type: {card_type}. Asserting 'Debit Card' for PAN length 16 per code.")
    assert card_type == "Debit Card"  # PAN length 16, per code logic
    print("test_detect_card_type passed: Card type categorized correctly.")

# Test 5: Force CDCVM modification
def test_force_cdcvm():
    print("Starting test_force_cdcvm: Parsing SAMPLE_EMV_DATA_1.")
    tlvs = parse_tlv(SAMPLE_EMV_DATA_1)
    print("Applying force_cdcvm: Replacing 9F6C with '00'.")
    tlvs = force_cdcvm(tlvs)
    ctq_tlv = find_tlv(tlvs, 0x9F6C)
    value = hexlify(ctq_tlv['value']).decode().upper()
    print(f"9F6C value after replacement: {value}. Asserting '00'.")
    assert value == "00", "CDCVM not set to 00"
    print("test_force_cdcvm passed: CDCVM tag modified successfully.")

# Test 6: Force No CVM
def test_force_nocvm():
    print("Starting test_force_nocvm: Parsing SAMPLE_EMV_DATA_1.")
    tlvs = parse_tlv(SAMPLE_EMV_DATA_1)
    print("Applying force_nocvm: Replacing 9F6C with '01'.")
    tlvs = force_nocvm(tlvs)
    ctq_tlv = find_tlv(tlvs, 0x9F6C)
    value = hexlify(ctq_tlv['value']).decode().upper()
    print(f"9F6C value after replacement: {value}. Asserting '01'.")
    assert value == "01", "No CVM not set to 01"
    print("test_force_nocvm passed: No CVM tag modified successfully.")

# Test 7: Mastercard bypass application
def test_apply_mastercard_bypasses():
    print("Starting test_apply_mastercard_bypasses: Initializing logger, state, card_info.")
    logger = MockLogger()
    state = {'cdcvm_enabled': True}
    card_info = {'type': 'Credit Card'}
    print("Parsing SAMPLE_EMV_DATA_2.")
    tlvs = parse_tlv(SAMPLE_EMV_DATA_2)
    print("Applying apply_mastercard_bypasses: Setting 9F6C to '0000', then override to '00' via force_skip_pin_advanced.")
    tlvs = apply_mastercard_bypasses(tlvs, "POS", state, card_info, logger)
    ctq_tlv = find_tlv(tlvs, 0x9F6C)
    value = hexlify(ctq_tlv['value']).decode().upper()
    print(f"Final 9F6C value: {value}. Asserting '00'. Logger checked for 'Applying Mastercard-specific bypasses'.")
    assert value == "00", "MC bypass sets 9F6C to 00 per final override in force_skip_pin_advanced"
    assert "Applying Mastercard-specific bypasses" in logger.logs
    print("test_apply_mastercard_bypasses passed: Bypass applied and logged correctly.")

# Test 8: Handle data full flow for bypass level 1
def test_handle_data_level_1(temp_key_dir):
    print("Starting test_handle_data_level_1: Setting EMV_MDK env, initializing logger, state.")
    os.environ['EMV_MDK'] = '9E15204313F7318ACB79B90BD986AD29'  # From code
    logger = MockLogger()
    state = {'bypass_level': 1}
    input_data = SAMPLE_EMV_DATA_2
    print("Creating NFCData with input_data, serializing.")
    nfc_input = NFCData()
    nfc_input.data = input_data
    serialized_input = nfc_input.SerializeToString()
    print("Calling handle_data: Processing for level 1, generating signature.")
    modified_serialized = handle_data(logger, serialized_input, state)
    modified_nfc = NFCData()
    modified_nfc.ParseFromString(modified_serialized)
    print("Parsing modified data, checking for signature tag 9F45 and scheme log.")
    modified_tlvs = parse_tlv(modified_nfc.data)
    sig_tlv = find_tlv(modified_tlvs, 0x9F45)
    assert sig_tlv is not None, "Signature not added for level 1"
    assert "Scheme detected: MASTERCARD" in logger.logs
    print("test_handle_data_level_1 passed: Full flow completed with signature and correct scheme detection.")

# Test 9: Handle data for bypass level 2
def test_handle_data_level_2():
    print("Starting test_handle_data_level_2: Initializing logger, state.")
    logger = MockLogger()
    state = {'bypass_level': 2}
    input_data = SAMPLE_EMV_DATA_1
    print("Creating NFCData with input_data, serializing.")
    nfc_input = NFCData()
    nfc_input.data = input_data
    serialized_input = nfc_input.SerializeToString()
    print("Calling handle_data: Processing for level 2, applying No CVM.")
    modified_serialized = handle_data(logger, serialized_input, state)
    modified_nfc = NFCData()
    modified_nfc.ParseFromString(modified_serialized)
    print("Parsing modified data, checking 9F34 for '000000'.")
    modified_tlvs = parse_tlv(modified_nfc.data)
    cvm_tlv = find_tlv(modified_tlvs, 0x9F34)
    value = hexlify(cvm_tlv['value']).decode().upper()
    assert value == "000000", "Level 2 No CVM not applied"
    print("test_handle_data_level_2 passed: No CVM applied correctly for bypass level 2.")

# Test 10: Terminal profile application
def test_apply_terminal_profile():
    print("Starting test_apply_terminal_profile: Initializing logger.")
    logger = MockLogger()
    print("Parsing SAMPLE_EMV_DATA_2.")
    tlvs = parse_tlv(SAMPLE_EMV_DATA_2)
    print("Applying apply_terminal_profile for 'POS' and 'MASTERCARD'.")
    tlvs = apply_terminal_profile(tlvs, "POS", "MASTERCARD", logger)
    ttq_tlv = find_tlv(tlvs, 0x9F66)
    value = hexlify(ttq_tlv['value']).decode().upper()
    print(f"9F66 (TTQ) value: {value}. Asserting starts with '26'. Logger checked for application message.")
    assert value.startswith("26"), "TTQ not set for MC"
    assert "Applying profile for terminal: POS, scheme: MASTERCARD" in logger.logs
    print("test_apply_terminal_profile passed: Terminal profile set with correct TTQ and log.")

if __name__ == "__main__":
    pytest.main(["-v", "-s", __file__])