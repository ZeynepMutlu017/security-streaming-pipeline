"""
to_elasticsearch.py
flows-clean  -> Elasticsearch index "flows"   (_id = flow_uid)
flows-alerts -> Elasticsearch index "alerts"  (_id = alert_id)

Messages are already JSON documents, so each micro-batch is sent to the
Elasticsearch bulk API as-is. The Kafka key is used as the document ID, so
re-sending a batch overwrites documents instead of duplicating them.

"""

import json
import urllib.request
import urllib.error

from pyspark.sql import SparkSession
from pyspark.sql import functions as F

BOOTSTRAP = "kafka:29092"
ES_URL = "http://elasticsearch:9200"
CHECKPOINT_DIR = "/opt/project/data/checkpoints"
MAX_OFFSETS_PER_TRIGGER = 5000

SETTINGS = {"number_of_shards": 1, "number_of_replicas": 0}

FLOWS_MAPPING = {
    "dynamic": "strict",
    "properties": {
        "flow_uid":    {"type": "keyword"},
        "event_time":  {"type": "date"},
        "src_ip":      {"type": "ip"},
        "src_port":    {"type": "integer"},
        "dst_ip":      {"type": "ip"},
        "dst_port":    {"type": "integer"},
        "protocol":    {"type": "integer"},
        "duration_us": {"type": "long"},
        "fwd_packets": {"type": "integer"},
        "bwd_packets": {"type": "integer"},
        "fwd_bytes":   {"type": "long"},
        "bwd_bytes":   {"type": "long"},
        "label":       {"type": "keyword"},
    },
}

ALERTS_MAPPING = {
    "dynamic": "strict",
    "properties": {
        "alert_id":         {"type": "keyword"},
        "alert_type":       {"type": "keyword"},
        "src_ip":           {"type": "ip"},
        "window_start":     {"type": "date"},
        "window_end":       {"type": "date"},
        "flows":            {"type": "integer"},
        "client_dst_ports": {"type": "integer"},
        "ftp_ssh_flows":    {"type": "integer"},
        "attack_flows":     {"type": "integer"},
        "labels":           {"type": "keyword"},
        "detected_at":      {"type": "date"},
    },
}

TARGETS = [
    ("flows-clean", "flows", FLOWS_MAPPING),
    ("flows-alerts", "alerts", ALERTS_MAPPING),
]

def es_request(method, path, body=None, content_type="application/json"):
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(f"{ES_URL}{path}", data=data, method=method, headers={"Content-Type": content_type})
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())


def create_index(index, mapping):
    try:
        es_request("HEAD", f"/{index}")
        print(f"[es] index '{index}' already exists")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        es_request("PUT", f"/{index}",
                   json.dumps({"settings": SETTINGS, "mappings": mapping}))
        print(f"[es] index '{index}' created")


def bulk_writer(index):
    def write_batch(batch_df, batch_id):
        rows = batch_df.collect()        
        if not rows:
            return
        lines = []
        for r in rows:
            lines.append(json.dumps({"index": {"_index": index, "_id": r["key"]}}))
            lines.append(r["value"])
        body = "\n".join(lines) + "\n"       
        resp = es_request("POST", "/_bulk", body, "application/x-ndjson")
        if resp.get("errors"):
            first = next(i["index"]["error"] for i in resp["items"] if "error" in i["index"])
            raise RuntimeError(f"[es] bulk errors in '{index}' batch {batch_id}: {first}")
        print(f"[es] {index}: batch {batch_id}, {len(rows)} docs")
    return write_batch

spark = (SparkSession.builder
         .appName("to_elasticsearch")
         .config("spark.sql.session.timeZone", "UTC")
         .getOrCreate())
spark.sparkContext.setLogLevel("WARN")

for topic, index, mapping in TARGETS:
    create_index(index, mapping)

    stream = (spark.readStream
              .format("kafka")
              .option("kafka.bootstrap.servers", BOOTSTRAP)
              .option("subscribe", topic)
              .option("startingOffsets", "earliest")
              .option("maxOffsetsPerTrigger", MAX_OFFSETS_PER_TRIGGER)
              .load()
              .select(F.col("key").cast("string").alias("key"),
                      F.col("value").cast("string").alias("value")))

    (stream.writeStream
     .foreachBatch(bulk_writer(index))
     .option("checkpointLocation", f"{CHECKPOINT_DIR}/es_{index}")
     .queryName(f"es_{index}")
     .start())

spark.streams.awaitAnyTermination()