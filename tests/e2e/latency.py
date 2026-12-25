"""Compare when the fake TV sent each frame with when PolyVerso's live view had
the picture ready (POLYVERSO_LIVE_TRACE). Usage: latency.py sent.json trace.txt"""
import json, statistics, sys
sent = [t for t, _ in json.load(open(sys.argv[1]))]
ready = [float(l) for l in open(sys.argv[2])]
lag = [r - s for r, s in zip(ready, sent)]
gaps = [i for i in range(len(sent) - 1) if sent[i + 1] - sent[i] > 0.15]
gl = [lag[i] for i in gaps if i < len(lag)]
msg = f"sent {len(sent)} pictures {len(ready)}  lag ms: median {1000*statistics.median(lag):.0f}  last10 {1000*statistics.mean(lag[-10:]):.0f}  max {1000*max(lag):.0f}"
if gl:
    msg += f" | frames right before a quiet spell ({len(gl)}): median {1000*statistics.median(gl):.0f} max {1000*max(gl):.0f}"
msg += f" | LAST frame lag {1000*lag[-1]:.0f} ms" if len(ready) >= len(sent) else " | LAST FRAME NEVER SHOWN"
print(msg)
