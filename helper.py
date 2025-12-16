import re
import string
import secrets
import hashlib
import math
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass
from enum import Enum


class StrengthLevel(Enum):
    VERY_WEAK = 1
    WEAK = 2
    FAIR = 3
    STRONG = 4
    VERY_STRONG = 5


@dataclass
class PasswordAnalysis:
    password: str
    strength: StrengthLevel
    score: int
    entropy: float
    crack_time: str
    issues: List[str]
    suggestions: List[str]
    checks: Dict[str, bool]


class CommonPasswords:
    
    TOP_1000 = [
        "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
        "111111", "1234567", "dragon", "123123", "baseball", "abc123", "football",
        "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop", "123321",
        "mustang", "1234567890", "michael", "654321", "superman", "1qaz2wsx",
        "7777777", "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1",
        "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster", "soccer",
        "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou", "2000",
        "charlie", "robert", "thomas", "hockey", "ranger", "daniel", "starwars",
        "klaster", "112233", "george", "computer", "michelle", "jessica", "pepper",
        "1111", "zxcvbn", "555555", "11111111", "131313", "freedom", "777777",
        "pass", "maggie", "159753", "aaaaaa", "ginger", "princess", "joshua",
        "cheese", "amanda", "summer", "love", "ashley", "nicole", "chelsea",
        "biteme", "matthew", "access", "yankees", "987654321", "dallas", "austin",
        "thunder", "taylor", "matrix", "mobilemail", "mom", "monitor", "monitoring",
        "montana", "moon", "moscow", "password1", "password123", "passw0rd",
        "admin", "admin123", "root", "toor", "administrator", "guest", "default",
        "welcome", "welcome1", "welcome123", "hello", "hello123", "test", "test123",
        "temp", "temp123", "changeme", "letmein123", "login", "user", "user123"
    ]
    
    KEYBOARD_PATTERNS = [
        "qwerty", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm",
        "1234567890", "0987654321", "qazwsx", "wsxedc", "edcrfv", "rfvtgb",
        "tgbyhn", "yhnujm", "ujmik", "qweasd", "asdzxc", "1qaz2wsx", "2wsx3edc",
        "!qaz@wsx", "qwaszx", "1234qwer", "qwer1234", "asdf1234", "1234asdf",
        "zaq12wsx", "xsw21qaz", "1q2w3e4r", "4r3e2w1q", "1q2w3e", "3e2w1q"
    ]
    
    LEET_SUBSTITUTIONS = {
        'a': ['4', '@'], 'e': ['3'], 'i': ['1', '!'], 'o': ['0'],
        's': ['5', '$'], 't': ['7'], 'b': ['8'], 'g': ['9']
    }
    
    @classmethod
    def is_common(cls, password: str) -> bool:
        lower_pass = password.lower()
        
        if lower_pass in [p.lower() for p in cls.TOP_1000]:
            return True
        
        deleet = cls._remove_leet(lower_pass)
        if deleet in [p.lower() for p in cls.TOP_1000]:
            return True
        
        stripped = re.sub(r'\d+$', '', lower_pass)
        if stripped in [p.lower() for p in cls.TOP_1000]:
            return True
        
        return False
    
    @classmethod
    def is_keyboard_pattern(cls, password: str) -> bool:
        lower_pass = password.lower()
        
        for pattern in cls.KEYBOARD_PATTERNS:
            if pattern in lower_pass or lower_pass in pattern:
                return True
            if pattern[::-1] in lower_pass:
                return True
        
        return False
    
    @classmethod
    def _remove_leet(cls, text: str) -> str:
        result = text
        for char, replacements in cls.LEET_SUBSTITUTIONS.items():
            for repl in replacements:
                result = result.replace(repl, char)
        return result


class PasswordAnalyzer:
    
    MIN_LENGTH = 8
    RECOMMENDED_LENGTH = 12
    STRONG_LENGTH = 16
    
    @classmethod
    def analyze(cls, password: str) -> PasswordAnalysis:
        checks = cls._run_checks(password)
        issues = cls._identify_issues(password, checks)
        suggestions = cls._generate_suggestions(password, checks, issues)
        entropy = cls._calculate_entropy(password)
        score = cls._calculate_score(password, checks, entropy)
        strength = cls._determine_strength(score)
        crack_time = cls._estimate_crack_time(entropy)
        
        return PasswordAnalysis(
            password="*" * len(password),
            strength=strength,
            score=score,
            entropy=round(entropy, 2),
            crack_time=crack_time,
            issues=issues,
            suggestions=suggestions,
            checks=checks
        )
    
    @classmethod
    def _run_checks(cls, password: str) -> Dict[str, bool]:
        return {
            "min_length": len(password) >= cls.MIN_LENGTH,
            "recommended_length": len(password) >= cls.RECOMMENDED_LENGTH,
            "has_uppercase": bool(re.search(r'[A-Z]', password)),
            "has_lowercase": bool(re.search(r'[a-z]', password)),
            "has_digit": bool(re.search(r'\d', password)),
            "has_special": bool(re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;\'`~]', password)),
            "no_common": not CommonPasswords.is_common(password),
            "no_keyboard_pattern": not CommonPasswords.is_keyboard_pattern(password),
            "no_repeating": not bool(re.search(r'(.)\1{2,}', password)),
            "no_sequential": not cls._has_sequential(password),
            "mixed_case": bool(re.search(r'[A-Z]', password) and re.search(r'[a-z]', password))
        }
    
    @classmethod
    def _has_sequential(cls, password: str) -> bool:
        sequences = [
            "abcdefghijklmnopqrstuvwxyz",
            "zyxwvutsrqponmlkjihgfedcba",
            "01234567890",
            "09876543210"
        ]
        
        lower_pass = password.lower()
        for seq in sequences:
            for i in range(len(seq) - 3):
                if seq[i:i+4] in lower_pass:
                    return True
        return False
    
    @classmethod
    def _calculate_entropy(cls, password: str) -> float:
        charset_size = 0
        
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'\d', password):
            charset_size += 10
        if re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;\'`~]', password):
            charset_size += 32
        
        if charset_size == 0:
            return 0
        
        entropy = len(password) * math.log2(charset_size)
        return entropy
    
    @classmethod
    def _calculate_score(cls, password: str, checks: Dict[str, bool], 
                        entropy: float) -> int:
        score = 0
        
        length = len(password)
        if length >= cls.MIN_LENGTH:
            score += 15
        if length >= cls.RECOMMENDED_LENGTH:
            score += 10
        if length >= cls.STRONG_LENGTH:
            score += 10
        
        if checks["has_uppercase"]:
            score += 10
        if checks["has_lowercase"]:
            score += 10
        if checks["has_digit"]:
            score += 10
        if checks["has_special"]:
            score += 15
        
        if checks["no_common"]:
            score += 10
        if checks["no_keyboard_pattern"]:
            score += 5
        if checks["no_repeating"]:
            score += 5
        if checks["no_sequential"]:
            score += 5
        
        if entropy >= 60:
            score += 10
        elif entropy >= 40:
            score += 5
        
        return min(score, 100)
    
    @classmethod
    def _determine_strength(cls, score: int) -> StrengthLevel:
        if score >= 80:
            return StrengthLevel.VERY_STRONG
        elif score >= 60:
            return StrengthLevel.STRONG
        elif score >= 40:
            return StrengthLevel.FAIR
        elif score >= 20:
            return StrengthLevel.WEAK
        else:
            return StrengthLevel.VERY_WEAK
    
    @classmethod
    def _estimate_crack_time(cls, entropy: float) -> str:
        guesses = 2 ** entropy
        guesses_per_second = 10_000_000_000
        
        seconds = guesses / guesses_per_second
        
        if seconds < 1:
            return "Instant"
        elif seconds < 60:
            return f"{int(seconds)} seconds"
        elif seconds < 3600:
            return f"{int(seconds / 60)} minutes"
        elif seconds < 86400:
            return f"{int(seconds / 3600)} hours"
        elif seconds < 31536000:
            return f"{int(seconds / 86400)} days"
        elif seconds < 31536000 * 100:
            return f"{int(seconds / 31536000)} years"
        elif seconds < 31536000 * 1000000:
            return f"{int(seconds / 31536000):,} years"
        else:
            return "Centuries+"
    
    @classmethod
    def _identify_issues(cls, password: str, checks: Dict[str, bool]) -> List[str]:
        issues = []
        
        if not checks["min_length"]:
            issues.append(f"Too short (minimum {cls.MIN_LENGTH} characters)")
        if not checks["has_uppercase"]:
            issues.append("Missing uppercase letters")
        if not checks["has_lowercase"]:
            issues.append("Missing lowercase letters")
        if not checks["has_digit"]:
            issues.append("Missing numbers")
        if not checks["has_special"]:
            issues.append("Missing special characters")
        if not checks["no_common"]:
            issues.append("Password is too common or easily guessed")
        if not checks["no_keyboard_pattern"]:
            issues.append("Contains keyboard pattern (e.g., qwerty)")
        if not checks["no_repeating"]:
            issues.append("Contains repeating characters")
        if not checks["no_sequential"]:
            issues.append("Contains sequential characters (e.g., abc, 123)")
        
        return issues
    
    @classmethod
    def _generate_suggestions(cls, password: str, checks: Dict[str, bool],
                             issues: List[str]) -> List[str]:
        suggestions = []
        
        if len(password) < cls.RECOMMENDED_LENGTH:
            suggestions.append(f"Increase length to at least {cls.RECOMMENDED_LENGTH} characters")
        
        if not checks["has_special"]:
            suggestions.append("Add special characters (!@#$%^&*)")
        
        if not checks["mixed_case"]:
            suggestions.append("Mix uppercase and lowercase letters")
        
        if not checks["no_common"]:
            suggestions.append("Avoid common words and passwords")
        
        if not checks["no_keyboard_pattern"]:
            suggestions.append("Avoid keyboard patterns")
        
        if len(issues) > 3:
            suggestions.append("Consider using a password generator")
        
        if not suggestions:
            suggestions.append("Your password meets security requirements")
        
        return suggestions


class PasswordGenerator:
    
    LOWERCASE = string.ascii_lowercase
    UPPERCASE = string.ascii_uppercase
    DIGITS = string.digits
    SPECIAL = "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    WORD_LIST = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
        "india", "juliet", "kilo", "lima", "mike", "november", "oscar", "papa",
        "quebec", "romeo", "sierra", "tango", "uniform", "victor", "whiskey",
        "xray", "yankee", "zulu", "blue", "green", "red", "yellow", "orange",
        "purple", "silver", "golden", "crystal", "shadow", "thunder", "storm",
        "river", "mountain", "forest", "ocean", "desert", "canyon", "valley"
    ]
    
    @classmethod
    def generate_random(cls, length: int = 16, 
                       use_uppercase: bool = True,
                       use_lowercase: bool = True,
                       use_digits: bool = True,
                       use_special: bool = True) -> str:
        charset = ""
        required = []
        
        if use_lowercase:
            charset += cls.LOWERCASE
            required.append(secrets.choice(cls.LOWERCASE))
        if use_uppercase:
            charset += cls.UPPERCASE
            required.append(secrets.choice(cls.UPPERCASE))
        if use_digits:
            charset += cls.DIGITS
            required.append(secrets.choice(cls.DIGITS))
        if use_special:
            charset += cls.SPECIAL
            required.append(secrets.choice(cls.SPECIAL))
        
        if not charset:
            charset = cls.LOWERCASE + cls.UPPERCASE + cls.DIGITS
        
        remaining_length = length - len(required)
        password_chars = required + [secrets.choice(charset) for _ in range(remaining_length)]
        
        secrets.SystemRandom().shuffle(password_chars)
        
        return ''.join(password_chars)
    
    @classmethod
    def generate_passphrase(cls, word_count: int = 4, separator: str = "-",
                           capitalize: bool = True, add_number: bool = True) -> str:
        words = [secrets.choice(cls.WORD_LIST) for _ in range(word_count)]
        
        if capitalize:
            words = [w.capitalize() for w in words]
        
        passphrase = separator.join(words)
        
        if add_number:
            passphrase += separator + str(secrets.randbelow(1000))
        
        return passphrase
    
    @classmethod
    def generate_pin(cls, length: int = 6) -> str:
        return ''.join(secrets.choice(cls.DIGITS) for _ in range(length))


class HashGenerator:
    
    ALGORITHMS = ["md5", "sha1", "sha256", "sha512", "bcrypt"]
    
    @classmethod
    def hash_password(cls, password: str, algorithm: str = "sha256") -> str:
        if algorithm == "md5":
            return hashlib.md5(password.encode()).hexdigest()
        elif algorithm == "sha1":
            return hashlib.sha1(password.encode()).hexdigest()
        elif algorithm == "sha256":
            return hashlib.sha256(password.encode()).hexdigest()
        elif algorithm == "sha512":
            return hashlib.sha512(password.encode()).hexdigest()
        else:
            return hashlib.sha256(password.encode()).hexdigest()
    
    @classmethod
    def get_hibp_hash(cls, password: str) -> Tuple[str, str]:
        sha1_hash = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]
        return prefix, suffix


class BreachChecker:
    
    HIBP_API = "https://api.pwnedpasswords.com/range/"
    
    @classmethod
    def check_breach(cls, password: str) -> Tuple[bool, int]:
        import urllib.request
        import urllib.error
        
        prefix, suffix = HashGenerator.get_hibp_hash(password)
        
        try:
            url = cls.HIBP_API + prefix
            request = urllib.request.Request(url, headers={"User-Agent": "PasswordAnalyzer/1.0"})
            response = urllib.request.urlopen(request, timeout=5)
            data = response.read().decode('utf-8')
            
            for line in data.splitlines():
                hash_suffix, count = line.split(':')
                if hash_suffix == suffix:
                    return True, int(count)
            
            return False, 0
            
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError):
            return False, -1


class ReportGenerator:
    
    @staticmethod
    def generate_text_report(analysis: PasswordAnalysis, breached: bool = False,
                            breach_count: int = 0) -> str:
        strength_icons = {
            StrengthLevel.VERY_WEAK: "🔴",
            StrengthLevel.WEAK: "🟠",
            StrengthLevel.FAIR: "🟡",
            StrengthLevel.STRONG: "🟢",
            StrengthLevel.VERY_STRONG: "💚"
        }
        
        lines = []
        lines.append("=" * 50)
        lines.append("  PASSWORD ANALYSIS REPORT")
        lines.append("=" * 50)
        lines.append(f"  Password:       {analysis.password}")
        lines.append(f"  Length:         {len(analysis.password)} characters")
        lines.append(f"  Strength:       {strength_icons[analysis.strength]} {analysis.strength.name}")
        lines.append(f"  Score:          {analysis.score}/100")
        lines.append(f"  Entropy:        {analysis.entropy} bits")
        lines.append(f"  Crack Time:     {analysis.crack_time}")
        
        if breached:
            lines.append(f"\n  ⚠️  BREACHED: Found in {breach_count:,} data breaches!")
        elif breach_count == 0:
            lines.append(f"\n  ✅ Not found in known data breaches")
        
        lines.append("\n" + "-" * 50)
        lines.append("  CHECKS:")
        lines.append("-" * 50)
        
        check_names = {
            "min_length": "Minimum length (8+)",
            "recommended_length": "Recommended length (12+)",
            "has_uppercase": "Has uppercase",
            "has_lowercase": "Has lowercase",
            "has_digit": "Has numbers",
            "has_special": "Has special characters",
            "no_common": "Not a common password",
            "no_keyboard_pattern": "No keyboard patterns",
            "no_repeating": "No repeating characters",
            "no_sequential": "No sequential characters"
        }
        
        for check, passed in analysis.checks.items():
            icon = "✓" if passed else "✗"
            name = check_names.get(check, check)
            lines.append(f"  [{icon}] {name}")
        
        if analysis.issues:
            lines.append("\n" + "-" * 50)
            lines.append("  ISSUES:")
            lines.append("-" * 50)
            for issue in analysis.issues:
                lines.append(f"  ❌ {issue}")
        
        if analysis.suggestions:
            lines.append("\n" + "-" * 50)
            lines.append("  SUGGESTIONS:")
            lines.append("-" * 50)
            for suggestion in analysis.suggestions:
                lines.append(f"  💡 {suggestion}")
        
        lines.append("\n" + "=" * 50)
        return "\n".join(lines)