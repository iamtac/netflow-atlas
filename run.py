"""Launcher for NetFlow Atlas local web dashboard."""
import uvicorn

if __name__ == "__main__":
    print("=" * 64)
    print("  NetFlow Atlas — Multi-Vendor Topology & Traffic Flow Analyzer")
    print("  Open in browser: http://127.0.0.1:8765")
    print("=" * 64)
    uvicorn.run("app.main:app", host="127.0.0.1", port=8765, reload=False)
