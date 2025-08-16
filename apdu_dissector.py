# apdu_dissector.py - Standalone script to parse and dissect APDUs from log file 'apdu_log.txt'.
# Run with python apdu_dissector.py after server runs and logs to the file.

import binascii
from datetime import datetime

LOG_FILE = 'apdu_log.txt'

def parse_log_line(line):
    try:
        timestamp_str, apdu_part = line.strip().split(" APDU: ")
        timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S.%f")
        apdu_bytes = binascii.unhexlify(apdu_part)
        return {'timestamp': timestamp, 'apdu': apdu_bytes}
    except:
        return None

def dissect_apdu(apdu):
    result = {}
    length = len(apdu)
    if length < 4:
        result['error'] = "APDU too short"
        return result
    result['CLA'], result['INS'], result['P1'], result['P2'] = apdu[0], apdu[1], apdu[2], apdu[3]
    if length == 4:
        return result
    if length == 5:
        result['LC'] = apdu[4]
        return result
    lc = apdu[4]
    if length == 5 + lc:
        result['LC'] = lc
        result['DATA'] = apdu[5:5+lc]
        return result
    if length == 6 + lc:
        result['LC'] = lc
        result['DATA'] = apdu[5:5+lc]
        result['LE'] = apdu[-1]
        return result
    if length >= 2:
        result['DATA'] = apdu[:-2]
        result['SW1'] = apdu[-2]
        result['SW2'] = apdu[-1]
        return result
    result['raw'] = apdu
    return result

def print_apdu_info(entry):
    ts = entry['timestamp'].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    dissected = dissect_apdu(entry['apdu'])
    print(f"[{ts}] APDU length: {len(entry['apdu'])}")
    for k,v in dissected.items():
        if isinstance(v, bytes):
            v = v.hex().upper()
        elif isinstance(v, int):
            v = f"0x{v:02X}"
        print(f" {k}: {v}")
    print('-'*40)

def main():
    with open(LOG_FILE, 'r') as f:
        for line in f:
            entry = parse_log_line(line)
            if entry:
                print_apdu_info(entry)

if __name__ == '__main__':
    main()