from ..tlv.tag_utils import replace_tag_value

def apply_profile(tlvs, logger=None):
    tlvs = replace_tag_value(tlvs, '9F66', '26004000')
    tlvs = replace_tag_value(tlvs, '9F33', 'E0B1C8')
    tlvs = replace_tag_value(tlvs, '9F35', '22')
    if logger:
        logger("Ingenico profile applied")
    return tlvs
