import nfc  # from nfcpy
from plugins.c2c_pb2 import NFCData  # your generated protobuf
from binascii import hexlify

# Common EMV AIDs (Application IDs) for contactless cards
EMV_AIDS = {
    'visa': bytes.fromhex('A0000000031010'),
    'mastercard': bytes.fromhex('A0000000041010'),
    'amex': bytes.fromhex('A00000002501')
}

def send_apdu(clf, target, apdu):
    """Send APDU command and get response."""
    data, sw1, sw2 = target.send_apdu(0x00, apdu[0], apdu[1], apdu[2:], 0)
    if sw1 == 0x90 and sw2 == 0x00:
        return data
    else:
        raise ValueError(f"APDU error: {sw1:02X} {sw2:02X}")

def capture_emv_data(profile='visa'):
    with nfc.ContactlessFrontend('usb') as clf:  # Assumes ACR122U or similar USB reader
        print("Hold your contactless card to the reader...")
        target = clf.connect(rdwr={'on-connect': lambda tag: tag})  # Wait for card
        if not target:
            raise RuntimeError("No card detected")

        # Select AID
        aid = EMV_AIDS.get(profile, EMV_AIDS['visa'])
        select_apdu = [0x00, 0xA4, 0x04, 0x00, len(aid)] + list(aid) + [0x00]
        pdol = send_apdu(clf, target, select_apdu)  # Response may include PDOL for GPO

        # GET PROCESSING OPTIONS (GPO) - example with empty PDOL
        gpo_apdu = [0x80, 0xA8, 0x00, 0x00, 0x02, 0x83, 0x00, 0x00]
        gpo_response = send_apdu(clf, target, gpo_apdu)

        # READ RECORD - example for SFI 1, record 1 (common for app data)
        read_record_apdu = [0x00, 0xB2, 0x01, 0x0C, 0x00]  # SFI 1 (shifted: 0x01 | 0x04<<3=0x0C)
        record_data = send_apdu(clf, target, read_record_apdu)

        # Combine responses into raw TLV bytes (real apps parse/concat more records)
        tlv_data = gpo_response + record_data  # Simplified; in production, parse and extract specific TLVs

        print(f"Captured TLV hex: {hexlify(tlv_data).decode().upper()}")

        # Serialize to protobuf for nfc-tool input
        nfc = NFCData()
        nfc.data = tlv_data
        with open('input.bin', 'wb') as f:
            f.write(nfc.SerializeToString())
        print("Saved as input.bin")

if __name__ == '__main__':
    capture_emv_data(profile='visa')  # Change to your card type
