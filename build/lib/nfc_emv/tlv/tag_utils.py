
from binascii import unhexlify

def find_tlv(tlvs, target_tag):
    for tlv in tlvs:
        if tlv['tag'] == target_tag:
            return tlv
    return None

def replace_tag_value(tlvs, tag_hex, new_value_hex):
    tag = int(tag_hex, 16)
    new_value = unhexlify(new_value_hex)
    target = find_tlv(tlvs, tag)
    if target:
        target['value'] = new_value
        target['length'] = len(new_value)
        target['children'] = None
    return tlvs
