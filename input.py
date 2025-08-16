from plugins.c2c_pb2 import NFCData
import binascii

# Example EMV TLV data (hex: tag 9F66 with value B6008000, as in visa.py)
tlv_hex = "9F6604B6008000"
tlv_bytes = binascii.unhexlify(tlv_hex)

nfc = NFCData()
nfc.data = tlv_bytes

with open("input.bin", "wb") as f:
    f.write(nfc.SerializeToString())

print("Generated input.bin")
