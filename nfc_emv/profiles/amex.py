from ..tlv.tag_utils import replace_tag_value

def apply_profile(tlvs, logger=None):
    tlvs = replace_tag_value(tlvs, '9F66', '36000000')
    tlvs = replace_tag_value(tlvs, '9F33', 'E0F0C0')
    tlvs = replace_tag_value(tlvs, '9F35', '22')
    if logger:
        logger("Amex profile applied")
    return tlvs
