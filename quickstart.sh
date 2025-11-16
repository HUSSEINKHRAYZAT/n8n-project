#!/bin/bash
# Quick Start Script for Log Enrichment

echo "🚀 Log Enrichment Quick Start"
echo "================================"
echo ""

# Check if .env file exists
if [ ! -f .env ]; then
    echo "❌ Error: .env file not found!"
    echo ""
    echo "Please create a .env file with your API keys."
    echo "Example:"
    echo "  ABUSEIPDB_API_KEY=your_key_here"
    echo "  VIRUSTOTAL_API_KEY=your_key_here"
    echo "  SHODAN_API_KEY=your_key_here"
    exit 1
fi

# Check if API keys are configured in .env
if grep -q "your_abuseipdb_key_here" .env 2>/dev/null; then
    echo "⚠️  Warning: API keys not fully configured in .env file!"
    echo ""
    echo "Please edit .env and add your API keys:"
    echo "  1. Get free API key from https://www.abuseipdb.com/register"
    echo "  2. Get free API key from https://www.virustotal.com/gui/join-us"
    echo "  3. Edit .env and replace placeholder values"
    echo ""
    echo "Or continue with mock data (no real API calls)"
    read -p "Continue anyway? (y/n) " -n 1 -r
    echo ""
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

echo ""
echo "Choose an option:"
echo "  1) Run quick test (100 rows) - Estimate processing time"
echo "  2) Process full dataset (~59K rows)"
echo "  3) Process sample (1000 rows) - For testing"
echo ""
read -p "Enter choice (1-3): " choice

case $choice in
    1)
        echo ""
        echo "🧪 Running quick test..."
        python3 test_setup.py
        ;;
    2)
        echo ""
        echo "⚡ Processing full dataset..."
        echo "This may take 10-30 minutes depending on API keys"
        python3 enrich_logs.py --input logs/firewall.csv
        
        if [ $? -eq 0 ]; then
            echo ""
            echo "✅ Processing complete!"
            echo ""
            echo "📊 View results:"
            echo "  Option 1: Open viz/dashboard.html in your browser"
            echo "  Option 2: Run: cd viz && python3 -m http.server 8000"
            echo "            Then visit: http://localhost:8000/dashboard.html"
        fi
        ;;
    3)
        echo ""
        echo "📝 Creating sample (1000 rows)..."
        head -n 1001 logs/firewall.csv > logs/sample_1000.csv
        echo "✅ Sample created"
        echo ""
        echo "⚡ Processing sample..."
        python3 enrich_logs.py --input logs/sample_1000.csv --output logs/enriched_sample.csv
        
        if [ $? -eq 0 ]; then
            echo ""
            echo "✅ Sample processing complete!"
            echo "📁 Output: logs/enriched_sample.csv"
        fi
        ;;
    *)
        echo "Invalid choice"
        exit 1
        ;;
esac
