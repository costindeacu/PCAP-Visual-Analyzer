
from src.capture_reader import CaptureReader
from src.timeline import TimelineAnalyzer
import os

print("=" * 60)
print("       PCAP VISUAL ANALYZER")
print("       TRAFFIC TIMELINE TEST")
print("=" * 60)

# Read capture
reader = CaptureReader(
    "data/captura_demo.pcapng"
)

packets = reader.read_capture()

# Analyze timeline
analyzer = TimelineAnalyzer(packets)

results = analyzer.analyze()

# Display report
analyzer.print_report(results)

# Generate chart
chart = analyzer.create_chart(results)

# Save chart
os.makedirs("reports", exist_ok=True)

chart.write_html(
    "reports/traffic_timeline.html"
)

print("\n[SUCCESS] Timeline analysis completed!")

print(
    "[SUCCESS] Timeline chart saved in reports/"
)

print("\nGenerated file:")
print("traffic_timeline.html")
