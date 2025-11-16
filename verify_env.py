#!/usr/bin/env python3
"""Quick verification that .env is loading correctly"""

import os
from dotenv import load_dotenv

# Load .env file
load_dotenv()

print("🔍 Verifying .env Configuration\n")
print("=" * 60)

apis = {
    'OpenAI': 'OPENAI_API_KEY',
    'DeepSeek': 'DEEPSEEK_API_KEY',
    'AbuseIPDB': 'ABUSEIPDB_API_KEY',
    'VirusTotal': 'VIRUSTOTAL_API_KEY',
    'IPInfo': 'IPINFO_API_KEY',
    'Shodan': 'SHODAN_API_KEY'
}

print("\n📋 API Keys Status:\n")
all_ready = True
for name, env_var in apis.items():
    key = os.getenv(env_var)
    if key and key != f'your_{name.lower()}_key_here':
        status = "✅ Configured"
        preview = f"{key[:10]}..." if len(key) > 10 else key
        print(f"  {name:15} {status:20} ({preview})")
    else:
        status = "⚠️  Not configured"
        print(f"  {name:15} {status}")
        if 'abuse' in name.lower():
            all_ready = False

print("\n⚙️  Rate Limits:\n")
print(f"  AbuseIPDB:  {os.getenv('ABUSEIPDB_RATE_LIMIT', 'default (60/min)')}")
print(f"  VirusTotal: {os.getenv('VIRUSTOTAL_RATE_LIMIT', 'default (4/min)')}")
print(f"  Shodan:     {os.getenv('SHODAN_RATE_LIMIT', 'default (1/min)')}")

print("\n" + "=" * 60)
if all_ready:
    print("\n✅ All critical APIs configured! Ready to process logs.")
    print("\nRun: ./quickstart.sh")
else:
    print("\n⚠️  Optional: Add AbuseIPDB key for full enrichment")
    print("   Or proceed with current APIs (still excellent results!)")
    print("\n   Get key: https://www.abuseipdb.com/register")
    print("\nRun: ./quickstart.sh (works without AbuseIPDB too!)")
