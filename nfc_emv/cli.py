# cli.py
import argparse
from nfc_emv.engine import process_nfc_data

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', required=True, help='Raw NFC data (binary file)')
    parser.add_argument('--profile', default='visa', help='Profile to apply')
    parser.add_argument('--cdcvm', action='store_true', help='Enable CDCVM')
    parser.add_argument('--dry-run', action='store_true', help='Analyze only, no changes')
    args = parser.parse_args()
    with open(args.input, 'rb') as f:
        data = f.read()
    result = process_nfc_data(data, profile=args.profile, enable_cdcvm=args.cdcvm, dry_run=args.dry_run)
    print("Processed result:", result.hex().upper())

if __name__ == "__main__":
    main()