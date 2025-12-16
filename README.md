# Password Security Analyzer

Analyze password strength, detect breached passwords, and generate secure passwords.

## Features

- Password strength analysis with scoring
- Entropy calculation and crack time estimation
- Breach detection via Have I Been Pwned API
- Secure password generation
- Passphrase generation
- PIN generation
- Password hashing (MD5, SHA1, SHA256, SHA512)

## Installation

```bash
git clone https://github.com/yourusername/Password-Analyzer.git
cd Password-Analyzer
```

No dependencies required.

## Usage

### Interactive Mode

```bash
python main.py
```

### Analyze Password

```bash
python main.py -a -p "YourPassword123"
python main.py -a -p "YourPassword123" -b     # Check breach database
python main.py -a -p "YourPassword123" -v     # Verbose output
```

### Generate Passwords

```bash
python main.py -g                    # 5 random passwords (16 chars)
python main.py -g -n 10 -l 20        # 10 passwords, 20 characters
python main.py --passphrase          # Generate passphrases
python main.py --pin -l 8            # Generate 8-digit PINs
```

### Hash Password

```bash
python main.py --hash -p "password"
```

## Sample Output

```
==================================================
  RESULTS
==================================================
  Strength:    🟡 FAIR
  Score:       [▓▓▓▓▓░░░░░] 55/100
  Entropy:     56.87 bits
  Crack Time:  152 days

  ⚠️  WARNING: Found in 12,456 data breaches!

  Issues Found:
    ❌ Missing uppercase letters
    ❌ Missing special characters
    ❌ Password is too common or easily guessed

  Suggestions:
    💡 Add special characters (!@#$%^&*)
    💡 Mix uppercase and lowercase letters
==================================================
```

## Password Generation

```
==================================================
  GENERATED PASSWORDS
==================================================

  Random Passwords (16 characters):

    1. j]F3|t3C6r#Cq?]l
       Entropy: 104.87 bits | Crack time: Centuries+

  Passphrases (4 words):

    1. Bravo-Yankee-Canyon-Echo-17
==================================================
```

## Checks Performed

| Check | Description |
|-------|-------------|
| Length | Minimum 8, recommended 12+ |
| Uppercase | Contains A-Z |
| Lowercase | Contains a-z |
| Numbers | Contains 0-9 |
| Special | Contains !@#$%^&* etc. |
| Common | Not in top 1000 passwords |
| Keyboard | No patterns like "qwerty" |
| Repeating | No "aaa" or "111" |
| Sequential | No "abc" or "123" |
| Breached | Not in known data breaches |

## Strength Levels

| Level | Score | Icon |
|-------|-------|------|
| Very Weak | 0-19 | 🔴 |
| Weak | 20-39 | 🟠 |
| Fair | 40-59 | 🟡 |
| Strong | 60-79 | 🟢 |
| Very Strong | 80-100 | 💚 |

## License

MIT