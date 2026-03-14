#!/usr/bin/env python3
"""
Email Validator - A comprehensive Python email validation tool
"""

import re
import sys
import smtplib
import socket
import struct
import random
from typing import NamedTuple


class ValidationResult(NamedTuple):
    email: str
    is_valid: bool
    checks: dict
    message: str


def validate_email_syntax(email: str) -> tuple[bool, str]:
    """Validate email syntax using RFC 5322 compliant regex."""
    if not email or not isinstance(email, str):
        return False, "Email must be a non-empty string"

    email = email.strip()

    if len(email) > 254:
        return False, "Email exceeds maximum length of 254 characters"

    # RFC 5322 compliant pattern
    pattern = r'^(?:[a-zA-Z0-9!#$%&\'*+/=?^_`{|}~-]+(?:\.[a-zA-Z0-9!#$%&\'*+/=?^_`{|}~-]+)*'
    pattern += r'|"(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21\x23-\x5b\x5d-\x7f]'
    pattern += r'|\\[\x01-\x09\x0b\x0c\x0e-\x7f])*")'
    pattern += r'@(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?'
    pattern += r'|\[(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
    pattern += r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?|[a-zA-Z0-9-]*[a-zA-Z0-9]:'
    pattern += r'(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21-\x5a\x53-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])+)\])$'

    if not re.match(pattern, email):
        return False, "Email format is invalid"

    local, domain = email.rsplit('@', 1)

    if len(local) > 64:
        return False, "Local part exceeds maximum length of 64 characters"

    return True, "Syntax is valid"


def check_disposable_email(domain: str) -> bool:
    """Check if the domain is a known disposable email provider."""
    disposable_domains = {
        "mailinator.com", "guerrillamail.com", "temp-mail.org",
        "throwaway.email", "yopmail.com", "10minutemail.com",
        "trashmail.com", "fakeinbox.com", "mailnull.com",
        "spamgourmet.com", "maildrop.cc", "sharklasers.com",
        "guerrillamailblock.com", "grr.la", "guerrillamail.info",
        "guerrillamail.biz", "guerrillamail.de", "guerrillamail.net",
        "guerrillamail.org", "spam4.me", "dispostable.com",
        "tempr.email", "discard.email", "cfl.ws", "spamherelots.com",
        "binkmail.com", "bob.email", "clrmail.com", "dingbone.com",
        "fudgerub.com", "lookugly.com", "senseless.email",
        "spamthisplease.com", "tempinbox.com"
    }
    return domain.lower() in disposable_domains


def build_dns_query(domain: str, qtype: int = 15) -> bytes:
    """Build a raw DNS query packet for MX (15) or A (1) records."""
    txid = random.randint(0, 65535)
    flags = 0x0100  # Standard query, recursion desired
    header = struct.pack('>HHHHHH', txid, flags, 1, 0, 0, 0)
    question = b''
    for label in domain.split('.'):
        enc = label.encode()
        question += bytes([len(enc)]) + enc
    question += b'\x00'
    question += struct.pack('>HH', qtype, 1)  # QTYPE, QCLASS IN
    return header, txid, header + question


def query_dns(domain: str, qtype: int = 15, dns_server: str = '8.8.8.8') -> tuple[bool, int]:
    """Send DNS query and return (success, answer_count)."""
    try:
        _, txid, packet = build_dns_query(domain, qtype)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        sock.sendto(packet, (dns_server, 53))
        response, _ = sock.recvfrom(512)
        sock.close()
        if len(response) < 12:
            return False, 0
        resp_txid = struct.unpack('>H', response[:2])[0]
        if resp_txid != txid:
            return False, 0
        flags = struct.unpack('>H', response[2:4])[0]
        rcode = flags & 0x000F
        ancount = struct.unpack('>H', response[6:8])[0]
        if rcode == 3:  # NXDOMAIN
            return False, 0
        return True, ancount
    except Exception:
        return False, 0


def check_mx_records(domain: str) -> tuple[bool, str]:
    """Check if the domain has valid MX records via raw DNS."""
    try:
        ok, count = query_dns(domain, qtype=15)
        if ok and count > 0:
            return True, f"Found {count} MX record(s)"
        # Fallback: check A record
        ok_a, count_a = query_dns(domain, qtype=1)
        if ok_a and count_a > 0:
            return True, "Domain has A record (no dedicated MX)"
        if not ok:
            return False, "Domain does not exist (NXDOMAIN)"
        return False, "No MX or A records found"
    except Exception as e:
        return False, f"DNS lookup error: {str(e)}"


def check_smtp(email: str, domain: str) -> tuple[bool, str]:
    """Perform SMTP verification to check if the mailbox exists."""
    try:
        with smtplib.SMTP(domain, timeout=10) as smtp:
            smtp.helo(socket.getfqdn())
            smtp.mail('verify@example.com')
            code, message = smtp.rcpt(email)
            smtp.quit()
            if code == 250:
                return True, "Mailbox exists"
            elif code == 550:
                return False, "Mailbox does not exist"
            else:
                return False, f"SMTP returned code {code}"
    except Exception as e:
        return None, f"SMTP check skipped: {str(e)}"


def validate_email(email: str, check_dns: bool = True, check_smtp_server: bool = False) -> ValidationResult:
    """
    Full email validation pipeline.
    
    Args:
        email: The email address to validate
        check_dns: Whether to check MX records (requires internet)
        check_smtp_server: Whether to verify mailbox via SMTP (slow, may be blocked)
    
    Returns:
        ValidationResult with detailed validation information
    """
    email = email.strip() if email else ""
    checks = {}

    # 1. Syntax check
    syntax_valid, syntax_msg = validate_email_syntax(email)
    checks['syntax'] = {'passed': syntax_valid, 'message': syntax_msg}

    if not syntax_valid:
        return ValidationResult(email, False, checks, f"❌ Invalid: {syntax_msg}")

    domain = email.rsplit('@', 1)[1]

    # 2. Disposable email check
    is_disposable = check_disposable_email(domain)
    checks['disposable'] = {
        'passed': not is_disposable,
        'message': "Disposable email detected" if is_disposable else "Not a disposable email"
    }

    # 3. DNS / MX Record check
    if check_dns:
        mx_valid, mx_msg = check_mx_records(domain)
        checks['mx_records'] = {'passed': mx_valid, 'message': mx_msg}
    else:
        checks['mx_records'] = {'passed': None, 'message': "DNS check skipped"}
        mx_valid = True  # Don't fail if skipped

    # 4. SMTP verification (optional)
    if check_smtp_server and check_dns:
        smtp_valid, smtp_msg = check_smtp(email, domain)
        checks['smtp'] = {'passed': smtp_valid, 'message': smtp_msg}
    else:
        checks['smtp'] = {'passed': None, 'message': "SMTP check skipped"}

    # Determine overall validity
    critical_checks = [
        checks['syntax']['passed'],
        not is_disposable or True,  # disposable is a warning, not a hard fail
        checks['mx_records']['passed'] if check_dns else True
    ]

    is_valid = all(c for c in critical_checks if c is not None)

    if is_valid and is_disposable:
        message = "⚠️  Valid but disposable email address"
    elif is_valid:
        message = "✅ Email is valid"
    else:
        failed = [k for k, v in checks.items() if v['passed'] is False]
        message = f"❌ Invalid: Failed checks - {', '.join(failed)}"

    return ValidationResult(email, is_valid, checks, message)


def print_result(result: ValidationResult, verbose: bool = True):
    """Pretty print the validation result."""
    print(f"\n{'='*50}")
    print(f"Email: {result.email}")
    print(f"Status: {result.message}")

    if verbose:
        print("\nDetailed Checks:")
        icons = {True: "✅", False: "❌", None: "⏭️ "}
        for check_name, check_data in result.checks.items():
            icon = icons.get(check_data['passed'], "❓")
            label = check_name.replace('_', ' ').title()
            print(f"  {icon} {label}: {check_data['message']}")

    print(f"{'='*50}\n")


def validate_multiple(emails: list[str], check_dns: bool = True) -> list[ValidationResult]:
    """Validate a list of email addresses."""
    results = []
    for email in emails:
        result = validate_email(email, check_dns=check_dns)
        results.append(result)
    return results


# ─── Main / Demo ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("🔍 Python Email Validator")
    print("=" * 50)

    # Test emails
    test_emails = [
        "user@example.com",
        "valid.email+tag@domain.co.uk",
        "invalid-email",
        "missing@domain",
        "@nodomain.com",
        "toolong" + "a" * 65 + "@example.com",
        "user@mailinator.com",          # disposable
        "user@gmail.com",
        "test..double.dot@example.com",
        "user@.invalid.com",
        "",
        "spaces in@email.com",
        "user@[192.168.1.1]",
    ]

    # Run syntax-only validation (no DNS needed)
    print("\n📋 Validating test emails (syntax check only):\n")
    for email in test_emails:
        result = validate_email(email, check_dns=False)
        print_result(result, verbose=True)

    # Interactive mode if no args
    if len(sys.argv) == 1:
        print("\n💡 Interactive Mode (press Ctrl+C to exit)")
        print("Note: DNS checks require internet access.\n")
        while True:
            try:
                email_input = input("Enter email to validate: ").strip()
                if not email_input:
                    continue
                result = validate_email(email_input, check_dns=True)
                print_result(result, verbose=True)
            except KeyboardInterrupt:
                print("\n\nGoodbye! 👋")
                break

    # CLI mode: python email_validator.py user@example.com
    elif len(sys.argv) > 1:
        for arg in sys.argv[1:]:
            result = validate_email(arg, check_dns=True)
            print_result(result, verbose=True)
        sys.exit(0 if all(validate_email(e).is_valid for e in sys.argv[1:]) else 1)
