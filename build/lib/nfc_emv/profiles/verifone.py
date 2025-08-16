from ..tlv.tag_utils import replace_tag_value

def apply_profile(tlvs, logger=None):
    tlvs = replace_tag_value(tlvs, '9F66', 'B600C000')
    tlvs = replace_tag_value(tlvs, '9F33', 'E0B8C8')
    tlvs = replace_tag_value(tlvs, '9F35', '22')
    if logger:
        logger("Verifone profile applied")
    return tlvs
