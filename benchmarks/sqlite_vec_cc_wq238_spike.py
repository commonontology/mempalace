"""Compare sqlite-vec with Chroma on the CC-WQ-238 v176 benchmark case set.

This is an evidence-only spike script. It builds temporary indexes from the
recorded v176 clean benchmark hits and deterministic local embeddings; it does
not read or mutate the live Studio-palace.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import statistics
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import chromadb
import sqlite_vec


DIMENSIONS = 128
TOP_K = 10
QUERY_REPETITIONS = 5
TOKEN_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class Document:
    id: str
    source_path: str
    text: str
    metadata: dict[str, Any]
    embedding: list[float]


def tokenise(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


def embed(text: str, dimensions: int = DIMENSIONS) -> list[float]:
    vector = [0.0] * dimensions
    for token in tokenise(text):
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        index = int.from_bytes(digest[:4], "big") % dimensions
        sign = 1.0 if digest[4] & 1 else -1.0
        vector[index] += sign
    norm = sum(value * value for value in vector) ** 0.5
    if norm == 0:
        return vector
    return [value / norm for value in vector]


def load_cases(eval_path: Path) -> list[dict[str, Any]]:
    data = json.loads(eval_path.read_text(encoding="utf-8"))
    clean = data.get("cleanRunResults")
    if isinstance(clean, dict):
        cases = [clean[key] for key in sorted(clean, key=lambda item: int(item))]
    elif isinstance(clean, list):
        cases = clean
    else:
        cases = data.get("caseResults", [])
    return cases


def hits_for_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    filtered = case.get("filteredPrimaryRun", {}).get("filteredTopTenHits")
    if filtered:
        return filtered
    return case.get("primaryRun", {}).get("topTenHits", [])


def build_documents(cases: list[dict[str, Any]]) -> list[Document]:
    grouped: dict[str, dict[str, Any]] = {}
    for case in cases:
        for hit in hits_for_case(case):
            source_path = hit.get("sourcePath") or "unknown"
            doc = grouped.setdefault(
                source_path,
                {
                    "source_path": source_path,
                    "wing": hit.get("wing"),
                    "room": hit.get("room"),
                    "scores": [],
                    "excerpts": [],
                    "case_ids": [],
                },
            )
            doc["scores"].append(hit.get("score"))
            excerpt = hit.get("excerptPreview") or ""
            if excerpt and excerpt not in doc["excerpts"]:
                doc["excerpts"].append(excerpt)
            if case.get("id") not in doc["case_ids"]:
                doc["case_ids"].append(case.get("id"))

    documents = []
    for index, doc in enumerate(sorted(grouped.values(), key=lambda item: item["source_path"])):
        text = "\n".join(
            [
                f"source_path: {doc['source_path']}",
                f"wing: {doc.get('wing') or ''}",
                f"room: {doc.get('room') or ''}",
                f"case_ids: {' '.join(str(case_id) for case_id in doc['case_ids'])}",
                *doc["excerpts"],
            ]
        )
        documents.append(
            Document(
                id=f"doc-{index:04d}",
                source_path=doc["source_path"],
                text=text,
                metadata={
                    "source_path": doc["source_path"],
                    "wing": doc.get("wing") or "",
                    "room": doc.get("room") or "",
                    "case_ids": ",".join(str(case_id) for case_id in doc["case_ids"]),
                },
                embedding=embed(text),
            )
        )
    return documents


def directory_size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    total = 0
    for root, _, files in os.walk(path):
        for file_name in files:
            try:
                total += (Path(root) / file_name).stat().st_size
            except OSError:
                pass
    return total


def package_size(module_file: str) -> int:
    path = Path(module_file).resolve()
    root = path.parent if path.is_file() else path
    return directory_size(root)


def build_chroma(documents: list[Document], path: Path):
    client = chromadb.PersistentClient(path=str(path))
    collection = client.get_or_create_collection(
        "cc_wq_238_spike",
        metadata={"hnsw:space": "l2"},
    )
    collection.add(
        ids=[doc.id for doc in documents],
        documents=[doc.text for doc in documents],
        metadatas=[doc.metadata for doc in documents],
        embeddings=[doc.embedding for doc in documents],
    )
    return collection


def query_chroma(collection, query: str, top_k: int) -> list[dict[str, Any]]:
    result = collection.query(
        query_embeddings=[embed(query)],
        n_results=top_k,
        include=["metadatas", "distances"],
    )
    ids = result.get("ids", [[]])[0]
    metadatas = result.get("metadatas", [[]])[0]
    distances = result.get("distances", [[]])[0]
    return [
        {
            "id": item_id,
            "source_path": (metadata or {}).get("source_path", ""),
            "distance": distance,
        }
        for item_id, metadata, distance in zip(ids, metadatas, distances)
    ]


def build_sqlite_vec(documents: list[Document], db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.enable_load_extension(True)
        sqlite_vec.load(conn)
        conn.execute(
            "create table documents (id integer primary key, external_id text not null, source_path text not null, text text not null)"
        )
        conn.execute(f"create virtual table vectors using vec0(embedding float[{DIMENSIONS}])")
        for rowid, doc in enumerate(documents, start=1):
            conn.execute(
                "insert into documents(id, external_id, source_path, text) values (?, ?, ?, ?)",
                (rowid, doc.id, doc.source_path, doc.text),
            )
            conn.execute(
                "insert into vectors(rowid, embedding) values (?, ?)",
                (rowid, json.dumps(doc.embedding)),
            )
        conn.commit()
    finally:
        conn.close()


def query_sqlite_vec(db_path: Path, query: str, top_k: int) -> list[dict[str, Any]]:
    conn = sqlite3.connect(db_path)
    try:
        conn.enable_load_extension(True)
        sqlite_vec.load(conn)
        rows = conn.execute(
            """
            select d.external_id, d.source_path, v.distance
            from vectors v
            join documents d on d.id = v.rowid
            where v.embedding match ? and k = ?
            order by v.distance
            """,
            (json.dumps(embed(query)), top_k),
        ).fetchall()
        return [
            {"id": external_id, "source_path": source_path, "distance": distance}
            for external_id, source_path, distance in rows
        ]
    finally:
        conn.close()


def median_latency_seconds(fn, repetitions: int = QUERY_REPETITIONS):
    latencies = []
    last_result = None
    for _ in range(repetitions):
        start = time.perf_counter()
        last_result = fn()
        latencies.append(time.perf_counter() - start)
    return statistics.median(latencies), latencies, last_result


def anchor_set(results: list[dict[str, Any]], top_k: int) -> set[str]:
    return {result["source_path"] for result in results[:top_k]}


def topk_overlap(chroma_results: list[dict[str, Any]], sqlite_results: list[dict[str, Any]], top_k: int) -> float:
    chroma_set = anchor_set(chroma_results, top_k)
    sqlite_set = anchor_set(sqlite_results, top_k)
    if not chroma_set:
        return 1.0 if not sqlite_set else 0.0
    return len(chroma_set & sqlite_set) / len(chroma_set)


def run_once(cases: list[dict[str, Any]], documents: list[Document], work_dir: Path, label: str):
    chroma_path = work_dir / f"chroma-{label}"
    sqlite_path = work_dir / f"sqlite-vec-{label}.db"
    collection = build_chroma(documents, chroma_path)
    build_sqlite_vec(documents, sqlite_path)

    per_case = []
    chroma_latencies = []
    sqlite_latencies = []
    for case in cases:
        chroma_median, chroma_samples, chroma_results = median_latency_seconds(
            lambda case=case: query_chroma(collection, case["query"], TOP_K)
        )
        sqlite_median, sqlite_samples, sqlite_results = median_latency_seconds(
            lambda case=case: query_sqlite_vec(sqlite_path, case["query"], TOP_K)
        )
        chroma_latencies.append(chroma_median)
        sqlite_latencies.append(sqlite_median)
        per_case.append(
            {
                "id": case["id"],
                "category": case["category"],
                "query": case["query"],
                "chromaMedianMs": round(chroma_median * 1000, 3),
                "sqliteVecMedianMs": round(sqlite_median * 1000, 3),
                "chromaLatencySamplesMs": [round(value * 1000, 3) for value in chroma_samples],
                "sqliteVecLatencySamplesMs": [round(value * 1000, 3) for value in sqlite_samples],
                "top10OverlapWithChroma": topk_overlap(chroma_results, sqlite_results, TOP_K),
                "top3OverlapWithChroma": topk_overlap(chroma_results, sqlite_results, 3),
                "chromaTop10": [result["source_path"] for result in chroma_results],
                "sqliteVecTop10": [result["source_path"] for result in sqlite_results],
            }
        )

    return {
        "label": label,
        "paths": {
            "chroma": str(chroma_path),
            "sqliteVec": str(sqlite_path),
        },
        "indexBytes": {
            "chroma": directory_size(chroma_path),
            "sqliteVec": sqlite_path.stat().st_size,
        },
        "medianLatencyMs": {
            "chroma": round(statistics.median(chroma_latencies) * 1000, 3),
            "sqliteVec": round(statistics.median(sqlite_latencies) * 1000, 3),
        },
        "perCase": per_case,
    }


def summarise_run(run: dict[str, Any]) -> dict[str, Any]:
    overlaps10 = [case["top10OverlapWithChroma"] for case in run["perCase"]]
    overlaps3 = [case["top3OverlapWithChroma"] for case in run["perCase"]]
    ratio = run["medianLatencyMs"]["sqliteVec"] / max(run["medianLatencyMs"]["chroma"], 0.001)
    by_category: dict[str, list[dict[str, Any]]] = {}
    for case in run["perCase"]:
        by_category.setdefault(case["category"], []).append(case)
    return {
        "medianTop10OverlapWithChroma": statistics.median(overlaps10),
        "meanTop10OverlapWithChroma": statistics.mean(overlaps10),
        "medianTop3OverlapWithChroma": statistics.median(overlaps3),
        "latencyRatioSqliteVecVsChroma": ratio,
        "categoryTop10Overlap": {
            category: statistics.mean([case["top10OverlapWithChroma"] for case in cases])
            for category, cases in sorted(by_category.items())
        },
    }


def compare_rebuilds(first: dict[str, Any], second: dict[str, Any]) -> dict[str, Any]:
    matches = 0
    per_case = []
    for left, right in zip(first["perCase"], second["perCase"]):
        left_top3 = left["sqliteVecTop10"][:3]
        right_top3 = right["sqliteVecTop10"][:3]
        matched = left_top3 == right_top3
        matches += int(matched)
        per_case.append({"id": left["id"], "matched": matched, "run1Top3": left_top3, "run2Top3": right_top3})
    med1 = first["medianLatencyMs"]["sqliteVec"]
    med2 = second["medianLatencyMs"]["sqliteVec"]
    variance = abs(med1 - med2) / max(statistics.mean([med1, med2]), 0.001)
    return {
        "matchedTop3Cases": matches,
        "comparedCases": len(per_case),
        "stabilityPercentage": round(100 * matches / max(len(per_case), 1), 2),
        "sqliteMedianLatencyVarianceFraction": variance,
        "perCase": per_case,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--eval-json", type=Path, required=True)
    parser.add_argument("--records-json", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, default=None)
    args = parser.parse_args()

    cases = load_cases(args.eval_json)
    documents = build_documents(cases)
    if not cases:
        raise SystemExit("no benchmark cases found")
    if not documents:
        raise SystemExit("no benchmark documents found")

    temp_root = args.work_dir or Path(tempfile.mkdtemp(prefix="mempalace-sqlite-vec-spike-"))
    temp_root.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(":memory:")
    try:
        conn.enable_load_extension(True)
        sqlite_vec.load(conn)
        sqlite_vec_version = conn.execute("select vec_version()").fetchone()[0]
    finally:
        conn.close()

    first = run_once(cases, documents, temp_root, "run1")
    second = run_once(cases, documents, temp_root, "run2")
    first_summary = summarise_run(first)
    rebuild = compare_rebuilds(first, second)

    success = {
        "loadsCleanlyOnWindows": sqlite_vec_version.startswith("v"),
        "ingestedAndQueriedSubset": len(first["perCase"]) == len(cases) and len(documents) > 0,
        "topKRecallEnoughForDeeperSpike": first_summary["medianTop10OverlapWithChroma"] >= 0.95,
        "latencyNoWorseThan2xChromaMedian": first_summary["latencyRatioSqliteVecVsChroma"] <= 2.0,
        "benchmarkVarianceWithin20Percent": rebuild["sqliteMedianLatencyVarianceFraction"] <= 0.20,
    }

    output = {
        "schema": "mempalace-sqlite-vec-cc-wq-238-spike-v1",
        "inputs": {
            "evalJson": str(args.eval_json),
            "recordsJson": str(args.records_json),
            "livePalaceReadOrMutation": False,
            "workDir": str(temp_root),
            "embeddingMethod": f"deterministic lexical hash {DIMENSIONS}d; same vectors supplied to Chroma and sqlite-vec",
            "topK": TOP_K,
            "queryRepetitions": QUERY_REPETITIONS,
        },
        "environment": {
            "sqliteVecVersion": sqlite_vec_version,
            "sqliteVecModuleFile": sqlite_vec.__file__,
            "sqliteVecPackageBytes": package_size(sqlite_vec.__file__),
            "python": os.sys.version,
        },
        "corpus": {
            "caseCount": len(cases),
            "documentCount": len(documents),
            "categories": sorted({case["category"] for case in cases}),
        },
        "run1": first,
        "run2": second,
        "summary": first_summary,
        "rebuildStability": rebuild,
        "successThresholds": success,
        "unblockCandidate": all(success.values()),
        "notes": [
            "This is backend parity evidence against the v176 recorded case-set subset, not a provider-promotion decision.",
            "Because the v176 forensic Chroma backup directory is absent locally, this run uses recorded clean top-10 anchors rather than the full 143,265-drawer palace.",
            "Identical deterministic embeddings isolate vector-store mechanics from embedding-model quality.",
        ],
    }
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(output, indent=2), encoding="utf-8")

    if args.work_dir is None:
        shutil.rmtree(temp_root, ignore_errors=True)

    print(json.dumps({
        "output": str(args.output_json),
        "unblockCandidate": output["unblockCandidate"],
        "summary": output["summary"],
        "rebuildStability": output["rebuildStability"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
