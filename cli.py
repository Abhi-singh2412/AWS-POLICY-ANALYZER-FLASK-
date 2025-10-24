import argparse
# Import functions from our new modules
from policy_analyzer import analyze_policy_file
from utils import hash_file_content, generate_strong_password


def main():
    """Sets up the main command line interface structure and dispatches commands."""
    
    parser = argparse.ArgumentParser(
        description="AWS IAM Policy Analyzer & Security Utility.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest='command', required=True)

    # 1. POLICY Command Subparser
    policy_parser = subparsers.add_parser(
        'policy', 
        help='Analyzes an AWS IAM Policy JSON file for security risks (e.g., wildcards, dangerous actions).'
    )
    policy_parser.add_argument(
        'file', 
        type=str, 
        help='Path to the IAM Policy JSON file (e.g., policy.json).'
    )

    # 2. HASH Command Subparser (from utils)
    hash_parser = subparsers.add_parser(
        'hash', 
        help='Calculate the SHA-256 hash of a local file.'
    )
    hash_parser.add_argument(
        'file', 
        type=str, 
        help='Path to the file to be hashed.'
    )

    # 3. PASS Command Subparser (from utils)
    pass_parser = subparsers.add_parser(
        'pass', 
        help='Generate a strong, random password.'
    )
    pass_parser.add_argument(
        '-l', '--length', 
        type=int, 
        default=16, 
        help='Length of the password to generate (default: 16).'
    )

    args = parser.parse_args()

    # --- Command Dispatch ---
    
    if args.command == 'policy':
        is_valid, all_findings = analyze_policy_file(args.file)
        
        if is_valid:
            print("\n" + "=" * 60)
            if not all_findings:
                print("[SUCCESS] Policy passed all current security checks. No critical findings.")
            else:
                print(f"[SUMMARY] Found {len(all_findings)} statements with security issues.")
                for item in all_findings:
                    print(f"\nStatement ID: {item['sid']}")
                    for finding in item['findings']:
                        print(f"  --> {finding}")
            print("=" * 60)
        
    elif args.command == 'hash':
        file_hash = hash_file_content(args.file)
        if file_hash:
            print(f"\n[SUCCESS] File: {args.file}\nSHA-256 Hash: {file_hash}")
            
    elif args.command == 'pass':
        new_password = generate_strong_password(args.length)
        print(f"\n[SUCCESS] Generated Password ({len(new_password)} chars): {new_password}")


if __name__ == "__main__":
    main()
