#!/usr/bin/env python3
"""
High-Performance Log Enrichment Script
Processes 40K+ firewall logs with threat intelligence APIs
"""

import csv
import pandas as pd
import requests
import json
import time
import yaml
import os
from dotenv import load_dotenv
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import threading

class RateLimiter:
    """Thread-safe rate limiter"""
    def __init__(self, max_calls, time_window=60):
        self.max_calls = max_calls
        self.time_window = time_window
        self.calls = []
        self.lock = threading.Lock()
    
    def wait_if_needed(self):
        with self.lock:
            now = time.time()
            # Remove old calls outside the time window
            self.calls = [t for t in self.calls if now - t < self.time_window]
            
            if len(self.calls) >= self.max_calls:
                sleep_time = self.time_window - (now - self.calls[0])
                if sleep_time > 0:
                    print(f"Rate limit reached, waiting {sleep_time:.1f}s...")
                    time.sleep(sleep_time)
                    self.calls = []
            
            self.calls.append(now)

class IPCache:
    """Cache for IP lookups to avoid duplicate API calls"""
    def __init__(self, cache_file):
        self.cache_file = Path(cache_file)
        self.cache = self._load_cache()
        self.lock = threading.Lock()
        self.hits = 0
        self.misses = 0
    
    def _load_cache(self):
        if self.cache_file.exists():
            with open(self.cache_file, 'r') as f:
                return json.load(f)
        return {}
    
    def get(self, ip):
        with self.lock:
            if ip in self.cache:
                self.hits += 1
                return self.cache[ip]
            self.misses += 1
            return None
    
    def set(self, ip, data):
        with self.lock:
            self.cache[ip] = data
    
    def save(self):
        with open(self.cache_file, 'w') as f:
            json.dump(self.cache, f, indent=2)
        print(f"\n💾 Cache saved: {len(self.cache)} IPs cached")
        print(f"   Cache hits: {self.hits} | misses: {self.misses}")
        if self.hits + self.misses > 0:
            hit_rate = (self.hits / (self.hits + self.misses)) * 100
            print(f"   Hit rate: {hit_rate:.1f}%")

class LogEnricher:
    def __init__(self, config_file='config.yaml'):
        # Load environment variables from .env file
        load_dotenv()
        
        with open(config_file, 'r') as f:
            self.config = yaml.safe_load(f)
        
        # Override API keys from .env file if available
        self.api_keys = {
            'abuseipdb': os.getenv('ABUSEIPDB_API_KEY', self.config['api_keys'].get('abuseipdb')),
            'virustotal': os.getenv('VIRUSTOTAL_API_KEY', self.config['api_keys'].get('virustotal')),
            'shodan': os.getenv('SHODAN_API_KEY', self.config['api_keys'].get('shodan')),
            'openai': os.getenv('OPENAI_API_KEY', self.config['api_keys'].get('openai')),
            'deepseek': os.getenv('DEEPSEEK_API_KEY', self.config['api_keys'].get('deepseek'))
        }
        
        # Override rate limits from .env if available
        if os.getenv('ABUSEIPDB_RATE_LIMIT'):
            self.config['processing']['rate_limits']['abuseipdb'] = int(os.getenv('ABUSEIPDB_RATE_LIMIT', 60))
        if os.getenv('VIRUSTOTAL_RATE_LIMIT'):
            self.config['processing']['rate_limits']['virustotal'] = int(os.getenv('VIRUSTOTAL_RATE_LIMIT', 4))
        if os.getenv('SHODAN_RATE_LIMIT'):
            self.config['processing']['rate_limits']['shodan'] = int(os.getenv('SHODAN_RATE_LIMIT', 1))
        
        self.processing = self.config['processing']
        self.thresholds = self.config['thresholds']
        
        # Initialize cache
        self.cache = IPCache(self.config['output']['cache_file'])
        
        # Initialize rate limiters
        self.rate_limiters = {
            'abuseipdb': RateLimiter(self.processing['rate_limits']['abuseipdb']),
            'virustotal': RateLimiter(self.processing['rate_limits']['virustotal']),
            'shodan': RateLimiter(self.processing['rate_limits']['shodan'])
        }
        
        # Stats
        self.stats = defaultdict(int)
        self.stats_lock = threading.Lock()
        self.progress_log_path = Path(self.config['output'].get('progress_log', 'logs/enrichment_progress.log'))

    def _read_header_columns(self, input_file):
        """Read header row to discover available columns."""
        try:
            return pd.read_csv(input_file, nrows=0).columns.tolist()
        except Exception as exc:
            raise RuntimeError(f"Unable to read CSV header from {input_file}: {exc}") from exc

    def _select_ip_columns(self, columns):
        """Return the IP columns that exist in the dataset."""
        candidates = ['Source IP Address', 'Destination IP Address']
        return [col for col in candidates if col in columns]

    def _estimate_unique_ips(self, input_file, ip_columns):
        """Estimate unique IPs by scanning the source/destination columns."""
        unique_ips = set()
        if not ip_columns:
            return unique_ips

        chunk_size = max(1000, self.processing['batch_size'])
        for chunk in pd.read_csv(input_file, usecols=ip_columns, chunksize=chunk_size, dtype=str):
            for col in ip_columns:
                cleaned = chunk[col].dropna().astype(str).str.strip()
                unique_ips.update(cleaned[cleaned != ""].tolist())

        return unique_ips

    def _count_rows(self, input_file):
        """Count data rows (excluding header) without loading everything into pandas."""
        with open(input_file, 'rb') as f:
            total = sum(1 for _ in f) - 1
        return max(total, 0)

    def _log_progress(self, message):
        """Append a progress line to the configured log file."""
        try:
            self.progress_log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.progress_log_path, 'a', encoding='utf-8') as log_file:
                timestamp = datetime.utcnow().isoformat() + "Z"
                log_file.write(f"{timestamp} {message}\n")
        except Exception:
            pass
    
    def check_abuseipdb(self, ip):
        """Check IP reputation on AbuseIPDB"""
        if not self.api_keys['abuseipdb'] or self.api_keys['abuseipdb'] in ['YOUR_ABUSEIPDB_KEY', 'your_abuseipdb_key_here']:
            return {'abuse_score': 0, 'is_whitelisted': False, 'total_reports': 0}
        
        try:
            self.rate_limiters['abuseipdb'].wait_if_needed()
            
            url = 'https://api.abuseipdb.com/api/v2/check'
            headers = {'Key': self.api_keys['abuseipdb'], 'Accept': 'application/json'}
            params = {'ipAddress': ip, 'maxAgeInDays': '90'}
            
            response = requests.get(url, headers=headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()['data']
                return {
                    'abuse_score': data.get('abuseConfidenceScore', 0),
                    'is_whitelisted': data.get('isWhitelisted', False),
                    'total_reports': data.get('totalReports', 0),
                    'country': data.get('countryCode', 'Unknown')
                }
            else:
                print(f"⚠️  AbuseIPDB error for {ip}: {response.status_code}")
                return {'abuse_score': 0, 'is_whitelisted': False, 'total_reports': 0}
                
        except Exception as e:
            print(f"❌ AbuseIPDB exception for {ip}: {str(e)}")
            return {'abuse_score': 0, 'is_whitelisted': False, 'total_reports': 0}
    
    def check_virustotal(self, ip):
        """Check IP on VirusTotal"""
        if not self.api_keys['virustotal'] or self.api_keys['virustotal'] in ['YOUR_VIRUSTOTAL_KEY', 'your_virustotal_key_here']:
            return {'malicious': 0, 'suspicious': 0, 'harmless': 0}
        
        try:
            self.rate_limiters['virustotal'].wait_if_needed()
            
            url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip}'
            headers = {'x-apikey': self.api_keys['virustotal']}
            
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()['data']['attributes']['last_analysis_stats']
                return {
                    'malicious': data.get('malicious', 0),
                    'suspicious': data.get('suspicious', 0),
                    'harmless': data.get('harmless', 0),
                    'undetected': data.get('undetected', 0)
                }
            else:
                print(f"⚠️  VirusTotal error for {ip}: {response.status_code}")
                return {'malicious': 0, 'suspicious': 0, 'harmless': 0}
                
        except Exception as e:
            print(f"❌ VirusTotal exception for {ip}: {str(e)}")
            return {'malicious': 0, 'suspicious': 0, 'harmless': 0}
    
    def check_shodan(self, ip):
        """Check IP on Shodan"""
        if not self.api_keys['shodan'] or self.api_keys['shodan'] in ['YOUR_SHODAN_KEY', 'your_shodan_key_here']:
            return {'ports': [], 'vulns': [], 'org': 'Unknown'}
        
        try:
            self.rate_limiters['shodan'].wait_if_needed()
            
            url = f'https://api.shodan.io/shodan/host/{ip}'
            params = {'key': self.api_keys['shodan']}
            
            response = requests.get(url, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'ports': data.get('ports', []),
                    'vulns': list(data.get('vulns', {}).keys()),
                    'org': data.get('org', 'Unknown'),
                    'isp': data.get('isp', 'Unknown')
                }
            else:
                return {'ports': [], 'vulns': [], 'org': 'Unknown'}
                
        except Exception as e:
            return {'ports': [], 'vulns': [], 'org': 'Unknown'}
    
    def analyze_port(self, port):
        """Analyze if port is suspicious"""
        # Common attack ports
        suspicious_ports = {
            22: 'SSH - Brute Force Target',
            23: 'Telnet - Insecure Protocol',
            445: 'SMB - Ransomware Vector',
            3389: 'RDP - Remote Access',
            1433: 'MSSQL - Database Attack',
            3306: 'MySQL - Database Attack',
            5432: 'PostgreSQL - Database Attack',
            6379: 'Redis - NoSQL Attack',
            27017: 'MongoDB - NoSQL Attack',
            8080: 'HTTP Proxy - Web Attack',
            8443: 'HTTPS Alt - Web Attack'
        }
        
        return suspicious_ports.get(int(port), None)
    
    def enrich_ip(self, ip):
        """Enrich single IP with all available data"""
        # Check cache first
        cached = self.cache.get(ip)
        if cached:
            return cached
        
        # Gather intelligence from multiple sources
        enriched = {
            'ip': ip,
            'timestamp': datetime.now().isoformat()
        }
        
        # AbuseIPDB
        abuse_data = self.check_abuseipdb(ip)
        enriched.update({
            'abuseipdb_score': abuse_data['abuse_score'],
            'abuseipdb_reports': abuse_data['total_reports'],
            'abuseipdb_whitelisted': abuse_data['is_whitelisted'],
            'country': abuse_data.get('country', 'Unknown')
        })
        
        # VirusTotal
        vt_data = self.check_virustotal(ip)
        enriched.update({
            'vt_malicious': vt_data['malicious'],
            'vt_suspicious': vt_data['suspicious'],
            'vt_harmless': vt_data['harmless']
        })
        
        # Shodan (optional - limited free tier)
        shodan_data = self.check_shodan(ip)
        enriched.update({
            'shodan_ports': ','.join(map(str, shodan_data['ports'])),
            'shodan_vulns': ','.join(shodan_data['vulns'][:5]),  # Limit to 5
            'shodan_org': shodan_data['org']
        })
        
        # Cache the result
        self.cache.set(ip, enriched)
        
        return enriched
    
    def process_row(self, row_data):
        """Process a single log row"""
        idx, row = row_data
        
        try:
            # Extract IPs
            source_ip = row['Source IP Address']
            dest_ip = row['Destination IP Address']
            
            # Enrich source IP
            source_enriched = self.enrich_ip(source_ip)
            
            # Analyze the log entry
            is_malicious = (
                source_enriched['abuseipdb_score'] > self.thresholds['abuse_score'] or
                source_enriched['vt_malicious'] > self.thresholds['vt_malicious'] or
                float(row.get('Anomaly Scores', 0)) > self.thresholds['anomaly_score']
            )
            
            # Check for suspicious ports
            dest_port = row.get('Destination Port', 0)
            port_analysis = self.analyze_port(dest_port)
            
            # Calculate threat level
            threat_level = 'Low'
            if is_malicious:
                if source_enriched['vt_malicious'] > 10:
                    threat_level = 'Critical'
                elif source_enriched['abuseipdb_score'] > 75:
                    threat_level = 'High'
                else:
                    threat_level = 'Medium'
            
            # Combine all data
            enriched_row = {
                **row.to_dict(),
                'abuseipdb_score': source_enriched['abuseipdb_score'],
                'abuseipdb_reports': source_enriched['abuseipdb_reports'],
                'vt_malicious': source_enriched['vt_malicious'],
                'vt_suspicious': source_enriched['vt_suspicious'],
                'shodan_ports': source_enriched['shodan_ports'],
                'shodan_vulns': source_enriched['shodan_vulns'],
                'country': source_enriched['country'],
                'is_malicious': is_malicious,
                'threat_level': threat_level,
                'port_analysis': port_analysis or 'Normal',
                'enrichment_timestamp': source_enriched['timestamp']
            }
            
            # Update stats
            with self.stats_lock:
                self.stats['processed'] += 1
                self.stats[threat_level] += 1
                if is_malicious:
                    self.stats['malicious'] += 1
            
            return enriched_row
            
        except Exception as e:
            print(f"❌ Error processing row {idx}: {str(e)}")
            return None
    
    def process_logs(self, input_file, output_file=None):
        """Process all logs with parallel execution."""
        self.stats = defaultdict(int)
        print("🚀 Starting log enrichment process...")
        print(f"📁 Input: {input_file}")

        # Reset progress log
        try:
            self.progress_log_path.parent.mkdir(parents=True, exist_ok=True)
            self.progress_log_path.write_text("")
        except Exception:
            pass

        print("\n📊 Gathering dataset metadata...")
        header_columns = self._read_header_columns(input_file)
        ip_columns = self._select_ip_columns(header_columns)
        unique_ips = self._estimate_unique_ips(input_file, ip_columns)
        total_rows = self._count_rows(input_file)

        print(f"   Total records: {total_rows:,}")
        print(f"   Unique IPs: {len(unique_ips):,}")

        api_calls_per_ip = 2  # AbuseIPDB + VirusTotal (Shodan optional)
        total_api_calls = len(unique_ips) * api_calls_per_ip
        avg_rate = 30  # Conservative estimate: 30 calls/min
        estimated_minutes = total_api_calls / avg_rate if avg_rate else 0

        print(f"   Estimated API calls: {total_api_calls:,}")
        print(f"   Estimated time: {estimated_minutes:.1f} minutes")

        print(f"\n⚙️  Processing with {self.processing['max_workers']} parallel workers...")

        if output_file is None:
            output_file = self.config['output']['enriched_csv']

        output_path = Path(output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        batch_size = self.processing['batch_size']
        start_time = time.time()
        rows_seen = 0

        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = None

            with ThreadPoolExecutor(max_workers=self.processing['max_workers']) as executor:
                chunk_iterator = pd.read_csv(input_file, chunksize=batch_size)

                for chunk in chunk_iterator:
                    if chunk.empty:
                        continue

                    futures = {
                        executor.submit(self.process_row, (idx, row)): idx
                        for idx, row in chunk.iterrows()
                    }

                    for future in as_completed(futures):
                        result = future.result()
                        if not result:
                            continue

                        if writer is None:
                            fieldnames = list(result.keys())
                            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                            writer.writeheader()

                        writer.writerow(result)

                    rows_seen += len(chunk)
                    elapsed = time.time() - start_time
                    rate = self.stats['processed'] / elapsed if elapsed > 0 else 0
                    remaining = max(total_rows - self.stats['processed'], 0)
                    eta = remaining / rate if rate > 0 else 0
                    progress = (rows_seen / total_rows) * 100 if total_rows else 100

                    progress_line = (
                        f"   Progress: {progress:.1f}% | "
                        f"Processed: {self.stats['processed']:,}/{total_rows:,} | "
                        f"Rate: {rate:.1f} rows/s | "
                        f"ETA: {eta/60:.1f}m | "
                        f"Malicious: {self.stats['malicious']} | "
                        f"Critical: {self.stats['Critical']} | "
                        f"High: {self.stats['High']}"
                    )

                    print(f"\r{progress_line}", end='', flush=True)
                    self._log_progress(progress_line)
                    csvfile.flush()

        print("\n")
        print(f"\n✅ Enrichment complete!")
        print(f"📁 Output saved: {output_path}")

        self.cache.save()

        elapsed_time = time.time() - start_time

        malicious_pct = (self.stats['malicious'] / self.stats['processed'] * 100) if self.stats['processed'] else 0
        avg_rate_final = self.stats['processed'] / elapsed_time if elapsed_time > 0 else 0

        print(f"\n📈 Summary:")
        print(f"   Total processed: {self.stats['processed']:,}")
        print(f"   Malicious: {self.stats['malicious']:,} ({malicious_pct:.1f}%)")
        print(f"   Critical: {self.stats['Critical']:,}")
        print(f"   High: {self.stats['High']:,}")
        print(f"   Medium: {self.stats['Medium']:,}")
        print(f"   Low: {self.stats['Low']:,}")
        print(f"   Processing time: {elapsed_time/60:.1f} minutes")
        print(f"   Average rate: {avg_rate_final:.1f} rows/second")
        self._log_progress(f"Enrichment complete ({self.stats['processed']} rows)")

        return None

def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Enrich firewall logs with threat intelligence')
    parser.add_argument('--input', '-i', default='logs/firewall.csv', help='Input CSV file')
    parser.add_argument('--output', '-o', help='Output CSV file (default: from config)')
    parser.add_argument('--config', '-c', default='config.yaml', help='Config file')
    parser.add_argument('--workers', '-w', type=int, help='Number of parallel workers')
    parser.add_argument('--batch', '-b', type=int, help='Batch size')
    
    args = parser.parse_args()
    
    # Initialize enricher
    enricher = LogEnricher(args.config)
    
    # Override settings if provided
    if args.workers:
        enricher.processing['max_workers'] = args.workers
    if args.batch:
        enricher.processing['batch_size'] = args.batch
    
    # Process logs
    enricher.process_logs(args.input, args.output)

if __name__ == '__main__':
    main()
