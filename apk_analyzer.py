"""Command-line entry point for the shared Android APK analyzer."""
from pathlib import Path

from analyzer.fast_analyzer import analyze_apk


def main():
    print("Android Malware Detection — Static APK Analyzer")
    apk_path = input("Enter APK path: ").strip().strip('"')
    if not apk_path:
        print("No APK path provided.")
        return

    try:
        result = analyze_apk(str(Path(apk_path).expanduser().resolve()))
    except KeyboardInterrupt:
        print("\nAnalysis stopped by user.")
        return
    except Exception as exc:
        print(f"ERROR: {exc}")
        raise SystemExit(1) from exc

    print(f"\nPackage: {result['package_name']}")
    print(f"Result: {result['prediction']}")
    print(f"Model: {result['model_name']}")
    print(f"Benign probability: {result['benign_probability'] * 100:.2f}%")
    print(f"Malware probability: {result['malware_probability'] * 100:.2f}%")
    print(f"Detected features: {len(result['detected_features'])}")
    for feature in result['detected_features']:
        print(f"  - {feature}")


if __name__ == "__main__":
    main()
