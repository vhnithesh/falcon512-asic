import numpy as np, sys
d = np.load(sys.argv[1]); T = d["traces"]
print("shape", T.shape, "min", T.min(), "max", T.max(), "clip frac", float((np.abs(T) > 0.49).mean()))
m = T.mean(0)
w = 500
blk = [float(np.std(m[i:i + w])) for i in range(0, T.shape[1], w)]
print("per-500-sample std of mean trace:", " ".join(f"{x:.4f}" for x in blk))
print("per-500 mean:", " ".join(f"{float(m[i:i+w].mean()):.3f}" for i in range(0, T.shape[1], w)))
print("cycles", d["cycles"][:4])
