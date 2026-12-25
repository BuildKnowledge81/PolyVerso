"""Compare when the fake TV sent each frame with when PolyVerso's live view had
the picture ready (POLYVERSO_LIVE_TRACE). Usage: latency.py sent.json trace.txt"""
import json, statistics, sys
sent = [t for t, _ in json.load(open(sys.argv[1]))]
ready = [float(l) for l in open(sys.argv[2]) if l.strip()]
lag = [r - s for r, s in zip(ready, sent)]
if not lag:
    sys.exit("no live-view pictures were decoded")
print(f"frames sent {len(sent)}, live pictures {len(ready)}")
print(f"live-view delay ms: first10 {1000*statistics.mean(lag[:10]):.0f}  median {1000*statistics.median(lag):.0f}  "
      f"last10 {1000*statistics.mean(lag[-10:]):.0f}  max {1000*max(lag):.0f}")
