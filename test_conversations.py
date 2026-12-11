
from src.capture_reader import CaptureReader
from src.conversations import ConversationAnalyzer
import os

print("=" * 60)
print("       PCAP VISUAL ANALYZER")
print("       CONVERSATION ANALYSIS TEST")
print("=" * 60)

# Read PCAP
reader = CaptureReader(
    "data/captura_demo.pcapng"
)

packets = reader.read_capture()

# Analyze conversations
analyzer = ConversationAnalyzer(packets)

results = analyzer.analyze()

# Print results
analyzer.print_report(results)

# Generate network graph
graph = analyzer.create_graph(results)

# Save graph
os.makedirs("reports", exist_ok=True)

graph.write_html(
    "reports/network_communication_graph.html"
)

print("\n[SUCCESS] Conversation analysis completed!")

print(
    "[SUCCESS] Network graph saved in reports/"
)

print("\nGenerated file:")
print("network_communication_graph.html")
