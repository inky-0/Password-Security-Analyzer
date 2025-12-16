import sys
import argparse
import getpass

from helper import (
    PasswordAnalyzer,
    PasswordGenerator,
    HashGenerator,
    BreachChecker,
    ReportGenerator,
    StrengthLevel
)


def print_banner():
    print("""
    ╔═══════════════════════════════════════════╗
    ║       PASSWORD SECURITY ANALYZER          ║
    ║    Strength Check & Breach Detection      ║
    ╚═══════════════════════════════════════════╝
    """)


def get_strength_bar(score: int) -> str:
    filled = score // 10
    empty = 10 - filled
    
    if score >= 80:
        color = "green"
        char = "█"
    elif score >= 60:
        color = "green"
        char = "▓"
    elif score >= 40:
        color = "yellow"
        char = "▓"
    else:
        color = "red"
        char = "░"
    
    return f"[{char * filled}{'░' * empty}] {score}/100"


def analyze_password(password: str, check_breach: bool = False, verbose: bool = False):
    print("\n  Analyzing password...")
    
    analysis = PasswordAnalyzer.analyze(password)
    
    breached = False
    breach_count = 0
    
    if check_breach:
        print("  Checking breach databases...")
        breached, breach_count = BreachChecker.check_breach(password)
    
    strength_icons = {
        StrengthLevel.VERY_WEAK: "🔴",
        StrengthLevel.WEAK: "🟠", 
        StrengthLevel.FAIR: "🟡",
        StrengthLevel.STRONG: "🟢",
        StrengthLevel.VERY_STRONG: "💚"
    }
    
    print("\n" + "=" * 50)
    print("  RESULTS")
    print("=" * 50)
    print(f"  Strength:    {strength_icons[analysis.strength]} {analysis.strength.name}")
    print(f"  Score:       {get_strength_bar(analysis.score)}")
    print(f"  Entropy:     {analysis.entropy} bits")
    print(f"  Crack Time:  {analysis.crack_time}")
    
    if check_breach:
        if breached:
            print(f"\n  ⚠️  WARNING: Found in {breach_count:,} data breaches!")
            print("  This password has been exposed and should NOT be used.")
        elif breach_count == -1:
            print("\n  ⚠️  Could not check breach database (network error)")
        else:
            print("\n  ✅ Not found in known data breaches")
    
    if analysis.issues:
        print("\n  Issues Found:")
        for issue in analysis.issues:
            print(f"    ❌ {issue}")
    
    if analysis.suggestions and analysis.strength != StrengthLevel.VERY_STRONG:
        print("\n  Suggestions:")
        for suggestion in analysis.suggestions:
            print(f"    💡 {suggestion}")
    
    if verbose:
        print("\n  Detailed Checks:")
        check_names = {
            "min_length": "Minimum length (8+)",
            "recommended_length": "Recommended length (12+)",
            "has_uppercase": "Uppercase letters",
            "has_lowercase": "Lowercase letters",
            "has_digit": "Numbers",
            "has_special": "Special characters",
            "no_common": "Not common password",
            "no_keyboard_pattern": "No keyboard patterns",
            "no_repeating": "No repeating chars",
            "no_sequential": "No sequential chars"
        }
        for check, passed in analysis.checks.items():
            icon = "✓" if passed else "✗"
            name = check_names.get(check, check)
            print(f"    [{icon}] {name}")
    
    print("\n" + "=" * 50)
    
    return analysis


def generate_passwords(count: int = 5, length: int = 16, 
                       passphrase: bool = False, pin: bool = False):
    print("\n" + "=" * 50)
    print("  GENERATED PASSWORDS")
    print("=" * 50)
    
    if pin:
        print(f"\n  PINs ({length} digits):\n")
        for i in range(count):
            generated = PasswordGenerator.generate_pin(length)
            print(f"    {i+1}. {generated}")
    
    elif passphrase:
        print(f"\n  Passphrases ({length} words):\n")
        for i in range(count):
            generated = PasswordGenerator.generate_passphrase(word_count=length)
            print(f"    {i+1}. {generated}")
    
    else:
        print(f"\n  Random Passwords ({length} characters):\n")
        for i in range(count):
            generated = PasswordGenerator.generate_random(length=length)
            analysis = PasswordAnalyzer.analyze(generated)
            print(f"    {i+1}. {generated}")
            print(f"       Entropy: {analysis.entropy} bits | Crack time: {analysis.crack_time}")
            print()
    
    print("=" * 50)


def hash_password(password: str, algorithm: str = "sha256"):
    print("\n" + "=" * 50)
    print("  PASSWORD HASHES")
    print("=" * 50)
    
    if algorithm == "all":
        algorithms = ["md5", "sha1", "sha256", "sha512"]
    else:
        algorithms = [algorithm]
    
    for algo in algorithms:
        hash_value = HashGenerator.hash_password(password, algo)
        print(f"\n  {algo.upper()}:")
        print(f"    {hash_value}")
    
    print("\n" + "=" * 50)


def interactive_mode():
    print_banner()
    
    while True:
        print("\n  Options:")
        print("    1. Analyze password")
        print("    2. Generate passwords")
        print("    3. Generate passphrases")
        print("    4. Generate PINs")
        print("    5. Hash password")
        print("    6. Exit")
        
        choice = input("\n  Select option (1-6): ").strip()
        
        if choice == "1":
            password = getpass.getpass("  Enter password: ")
            if password:
                check = input("  Check breach database? (y/n): ").lower() == 'y'
                analyze_password(password, check_breach=check, verbose=True)
        
        elif choice == "2":
            try:
                length = int(input("  Password length (default 16): ") or "16")
                count = int(input("  How many (default 5): ") or "5")
                generate_passwords(count=count, length=length)
            except ValueError:
                print("  Invalid input")
        
        elif choice == "3":
            try:
                words = int(input("  Number of words (default 4): ") or "4")
                count = int(input("  How many (default 5): ") or "5")
                generate_passwords(count=count, length=words, passphrase=True)
            except ValueError:
                print("  Invalid input")
        
        elif choice == "4":
            try:
                length = int(input("  PIN length (default 6): ") or "6")
                count = int(input("  How many (default 5): ") or "5")
                generate_passwords(count=count, length=length, pin=True)
            except ValueError:
                print("  Invalid input")
        
        elif choice == "5":
            password = getpass.getpass("  Enter password: ")
            if password:
                hash_password(password, algorithm="all")
        
        elif choice == "6":
            print("\n  Goodbye!\n")
            break
        
        else:
            print("  Invalid option")


def main():
    parser = argparse.ArgumentParser(
        description="Password Security Analyzer - Check strength and breaches",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py -a                           # Analyze (prompted)
  python main.py -a -p "MyPassword123"        # Analyze password
  python main.py -a -p "MyPassword123" -b     # Check breach database
  python main.py -g                           # Generate 5 passwords
  python main.py -g -n 10 -l 20               # Generate 10 passwords, 20 chars
  python main.py --passphrase                 # Generate passphrases
  python main.py --pin -l 8                   # Generate 8-digit PINs
  python main.py --hash -p "password"         # Show password hashes
  python main.py                              # Interactive mode
        """
    )
    
    parser.add_argument("-a", "--analyze", action="store_true",
                       help="Analyze password strength")
    parser.add_argument("-g", "--generate", action="store_true",
                       help="Generate random passwords")
    parser.add_argument("--passphrase", action="store_true",
                       help="Generate passphrases")
    parser.add_argument("--pin", action="store_true",
                       help="Generate numeric PINs")
    parser.add_argument("--hash", action="store_true",
                       help="Generate password hashes")
    
    parser.add_argument("-p", "--password", metavar="PASS",
                       help="Password to analyze or hash")
    parser.add_argument("-b", "--breach", action="store_true",
                       help="Check Have I Been Pwned database")
    parser.add_argument("-l", "--length", type=int, default=16,
                       help="Password length or word count (default: 16)")
    parser.add_argument("-n", "--number", type=int, default=5,
                       help="Number of passwords to generate (default: 5)")
    parser.add_argument("-v", "--verbose", action="store_true",
                       help="Verbose output")
    
    args = parser.parse_args()
    
    if not any([args.analyze, args.generate, args.passphrase, args.pin, args.hash]):
        interactive_mode()
        return 0
    
    print_banner()
    
    if args.analyze:
        if args.password:
            password = args.password
        else:
            password = getpass.getpass("  Enter password to analyze: ")
        
        if password:
            analyze_password(password, check_breach=args.breach, verbose=args.verbose)
    
    elif args.generate:
        generate_passwords(count=args.number, length=args.length)
    
    elif args.passphrase:
        generate_passwords(count=args.number, length=args.length if args.length != 16 else 4, 
                          passphrase=True)
    
    elif args.pin:
        generate_passwords(count=args.number, length=args.length if args.length != 16 else 6,
                          pin=True)
    
    elif args.hash:
        if args.password:
            password = args.password
        else:
            password = getpass.getpass("  Enter password to hash: ")
        
        if password:
            hash_password(password, algorithm="all")
    
    return 0


if __name__ == "__main__":
    sys.exit(main())