"""Compare two Bev prediction files (reproduce.sh step 6): same ids, same answers, probabilities within a tolerance.

    python3 tools/compare_preds.py RECORDED.jsonl REBUILT.jsonl [--tol 1e-4]
"""
import argparse
import json

ap = argparse.ArgumentParser()
ap.add_argument("a")
ap.add_argument("b")
ap.add_argument("--tol", type=float, default=1e-4)
x = ap.parse_args()
A = {r["id"]: r for r in map(json.loads, open(x.a))}
B = {r["id"]: r for r in map(json.loads, open(x.b))}
assert A.keys() == B.keys(), f"id sets differ: {len(A)} vs {len(B)}"
diff_ans = max_dp = 0
for i in A:
    for q, a in A[i]["raw"].items():
        b = B[i]["raw"][q]
        for o, p in a["probabilities"].items():
            max_dp = max(max_dp, abs(p - b["probabilities"][o]))
    diff_ans += sum(A[i]["answers"][q]["answer"] != B[i]["answers"][q]["answer"] for q in A[i]["answers"])
print(f"{len(A)} findings: answers different {diff_ans}, max probability difference {max_dp:.2e} (tolerance {x.tol})")
raise SystemExit(0 if diff_ans == 0 and max_dp <= x.tol else 1)
