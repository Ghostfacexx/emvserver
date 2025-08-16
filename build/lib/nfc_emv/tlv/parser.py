
def parse_tlv(data):
    tlvs, i = [], 0
    while i < len(data):
        tag = data[i]
        i += 1
        if tag & 0x1F == 0x1F:
            tag = (tag << 8) | data[i]
            i += 1
        length = data[i]
        i += 1
        if length & 0x80:
            num_bytes = length & 0x7F
            length = int.from_bytes(data[i:i+num_bytes], 'big')
            i += num_bytes
        value = data[i:i+length]
        i += length
        tlvs.append({'tag': tag, 'length': length, 'value': value, 'children': None})
    return tlvs
