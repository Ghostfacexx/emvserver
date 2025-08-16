
from .tlv.parser import parse_tlv
from .tlv.builder import build_tlv
from .tlv.tag_utils import replace_tag_value
from plugins.c2c_pb2 import NFCData

def load_profile(profile_name):
    from importlib import import_module
    return import_module(f"nfc_emv.profiles.{profile_name}")

def process_nfc_data(data, profile='visa', enable_cdcvm=True, dry_run=False, logger=print):
    nfc_data = NFCData()
    nfc_data.ParseFromString(data)
    tlvs = parse_tlv(nfc_data.data)
    if dry_run:
        logger("Dry run enabled – no changes applied.")
        return data
    profile_module = load_profile(profile)
    tlvs = profile_module.apply_profile(tlvs, logger)
    if enable_cdcvm:
        tlvs = replace_tag_value(tlvs, '9F35', '22')
    modified = build_tlv(tlvs)
    nfc_data.data = modified
    return nfc_data.SerializeToString()
