
def build_tlv(tlvs):
    result = bytearray()
    for tlv in tlvs:
        tag = tlv['tag']
        tag_bytes = tag.to_bytes((tag.bit_length() + 7) // 8, 'big')
        value = tlv['value']
        length = len(value)
        if length < 0x80:
            len_bytes = bytes([length])
        else:
            len_len = (length.bit_length() + 7) // 8
            len_bytes = bytes([0x80 | len_len]) + length.to_bytes(len_len, 'big')
        result += tag_bytes + len_bytes + value
    return bytes(result)
