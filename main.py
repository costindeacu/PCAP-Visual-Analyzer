
import argparse
from pathlib import Path

from src.capture_reader import CaptureReader
from src.protocol_stats import ProtocolAnalyzer
from src.conversations import ConversationAnalyzer
from src.timeline import TimelineAnalyzer
from src.extractors import TrafficExtractor
from src.report_builder import ReportBuilder


def main():

    parser = argparse.ArgumentParser(
        description="PCAP Visual Analyzer"
    )

    parser.add_argument(
        "pcap",
        nargs="?",
        default="data/captura_demo.pcapng",
        help="Input PCAP or PCAPNG file"
    )

    parser.add_argument(
        "-o",
        "--output",
        default="reports/pcap_analysis_report.html",
        help="Output HTML report"
    )

    args = parser.parse_args()

    print("=" * 65)
    print("              PCAP VISUAL ANALYZER")
    print("=" * 65)

    # 1. Read capture
    print("\n[1/6] Reading PCAP capture...")

    reader = CaptureReader(args.pcap)
    packets = reader.read_capture()

    # 2. Protocol analysis
    print("\n[2/6] Analyzing protocols...")

    protocol_analyzer = ProtocolAnalyzer(packets)
    protocol_results = protocol_analyzer.analyze()

    pie_chart, bar_chart = (
        protocol_analyzer.create_charts(protocol_results)
    )

    # 3. Conversation analysis
    print("\n[3/6] Analyzing conversations...")

    conversation_analyzer = ConversationAnalyzer(packets)
    conversation_results = conversation_analyzer.analyze()

    network_graph = conversation_analyzer.create_graph(
        conversation_results
    )

    # 4. Timeline analysis
    print("\n[4/6] Analyzing traffic timeline...")

    timeline_analyzer = TimelineAnalyzer(packets)
    timeline_results = timeline_analyzer.analyze()

    timeline_chart = timeline_analyzer.create_chart(
        timeline_results
    )

    # 5. DNS / HTTP / TLS extraction
    print("\n[5/6] Extracting DNS, HTTP and TLS information...")

    extractor = TrafficExtractor(packets)
    extraction_results = extractor.analyze()

    # 6. Build final report
    print("\n[6/6] Generating final HTML report...")

    builder = ReportBuilder()

    output_file = builder.build_report(
        output_file=args.output,
        protocol_results=protocol_results,
        pie_chart=pie_chart,
        bar_chart=bar_chart,
        conversation_results=conversation_results,
        network_graph=network_graph,
        timeline_results=timeline_results,
        timeline_chart=timeline_chart,
        extraction_results=extraction_results
    )

    print("\n" + "=" * 65)
    print("             ANALYSIS COMPLETED SUCCESSFULLY")
    print("=" * 65)

    print("Input:", args.pcap)
    print("Packets:", len(packets))
    print("Output:", output_file.resolve())

    print("\nOpen the HTML report in your browser.")


if __name__ == "__main__":
    main()
