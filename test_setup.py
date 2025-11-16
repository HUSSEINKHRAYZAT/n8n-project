#!/usr/bin/env python3
"""
Quick test script to verify setup and estimate processing time
Processes first 100 rows as a test
"""

import sys
import time
import os
from dotenv import load_dotenv
from enrich_logs import LogEnricher

def test_setup():
    """Test the setup and configuration"""
    print("🧪 Testing Log Enrichment Setup\n")
    print("=" * 60)
    
    # Test 1: Check .env file
    print("\n1️⃣  Checking .env file...")
    load_dotenv()
    if not os.path.exists('.env'):
        print("   ⚠️  .env file not found")
        print("   Create .env file with your API keys")
    else:
        print("   ✅ .env file found")
    
    # Test 2: Check config file
    print("\n2️⃣  Checking configuration...")
    try:
        enricher = LogEnricher('config.yaml')
        print("   ✅ Config file loaded successfully")
    except Exception as e:
        print(f"   ❌ Error loading config: {e}")
        return False
    
    # Test 3: Check API keys
    print("\n3️⃣  Checking API keys from .env...")
    api_status = {}
    for api, key in enricher.api_keys.items():
        if key and key not in [f'YOUR_{api.upper()}_KEY', f'your_{api}_key_here', None]:
            api_status[api] = "✅ Configured"
        else:
            api_status[api] = "⚠️  Not configured (will use mock data)"
    
    for api, status in api_status.items():
        print(f"   {api}: {status}")
    
    # Test 3: Check input file
    print("\n4️⃣  Checking input file...")
    try:
        import pandas as pd
        df = pd.read_csv('logs/firewall.csv', nrows=5)
        print(f"   ✅ Input file found: {len(pd.read_csv('logs/firewall.csv'))} total rows")
        print(f"   Sample columns: {', '.join(df.columns[:5])}...")
    except Exception as e:
        print(f"   ❌ Error reading input file: {e}")
        return False
    
    # Test 4: Quick performance test
    print("\n5️⃣  Running performance test (100 rows)...")
    print("   This will help estimate total processing time\n")
    
    start_time = time.time()
    
    # Create test dataset
    test_df = pd.read_csv('logs/firewall.csv', nrows=100)
    test_df.to_csv('logs/test_sample.csv', index=False)
    
    # Process test data
    try:
        enricher.process_logs('logs/test_sample.csv', 'logs/test_enriched.csv')
        elapsed = time.time() - start_time
        
        # Calculate estimates
        rate = 100 / elapsed
        total_rows = len(pd.read_csv('logs/firewall.csv'))
        estimated_time = total_rows / rate
        
        print(f"\n📊 Performance Test Results:")
        print(f"   Processed: 100 rows")
        print(f"   Time taken: {elapsed:.1f} seconds")
        print(f"   Rate: {rate:.1f} rows/second")
        print(f"\n🎯 Estimated total processing time:")
        print(f"   For {total_rows:,} rows: ~{estimated_time/60:.1f} minutes")
        print(f"   With cache (second run): ~{estimated_time/60*0.2:.1f} minutes")
        
        # Clean up test files
        os.remove('logs/test_sample.csv')
        os.remove('logs/test_enriched.csv')
        
        print("\n✅ All tests passed! Ready to process full dataset.")
        print("\nTo start full processing, run:")
        print("   python3 enrich_logs.py --input logs/firewall.csv")
        
        return True
        
    except Exception as e:
        print(f"\n❌ Error during test: {e}")
        return False

if __name__ == '__main__':
    success = test_setup()
    sys.exit(0 if success else 1)
