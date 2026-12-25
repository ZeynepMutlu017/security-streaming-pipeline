"""
Rules:
  1. port_scan   : client_dst_ports >= 500
  2. brute_force : ftp_ssh_flows >= 20 and ftp_ssh_flows / flows >= 0.8
  3. dos         : flows >= 2000

"""

from pyspark.sql import SparkSession
from pyspark.sql import functions as F
from pyspark.sql.types import (StructType, StructField, StringType, IntegerType, LongType)

BOOTSTRAP = "kafka:29092"
INPUT_TOPIC = "flows-clean"
ALERT_TOPIC = "flows-alerts"
CHECKPOINT_DIR = "/opt/project/data/checkpoints"
WATERMARK = "10 minutes"
WINDOW = "1 minute"
MAX_OFFSETS_PER_TRIGGER = 500
TS_FORMAT = "yyyy-MM-dd'T'HH:mm:ss'Z'"

# Rule thresholds
PORT_SCAN_MIN_PORTS = 500
BRUTE_FORCE_MIN_FLOWS = 20
BRUTE_FORCE_MIN_RATIO = 0.8
DOS_MIN_FLOWS = 2000

spark = (SparkSession.builder
         .appName("detect_stream")
         .config("spark.sql.session.timeZone", "UTC")
         .config("spark.sql.shuffle.partitions", "4")
         .getOrCreate())
spark.sparkContext.setLogLevel("WARN")

schema = StructType([
    StructField("flow_uid", StringType()),
    StructField("event_time", StringType()),
    StructField("src_ip", StringType()),
    StructField("src_port", IntegerType()),
    StructField("dst_ip", StringType()),
    StructField("dst_port", IntegerType()),
    StructField("protocol", IntegerType()),
    StructField("duration_us", LongType()),
    StructField("fwd_packets", IntegerType()),
    StructField("bwd_packets", IntegerType()),
    StructField("fwd_bytes", LongType()),
    StructField("bwd_bytes", LongType()),
    StructField("label", StringType()),
])

# Read clean flows
flows = (spark.readStream
         .format("kafka")
         .option("kafka.bootstrap.servers", BOOTSTRAP)
         .option("subscribe", INPUT_TOPIC)
         .option("startingOffsets", "earliest")
         .option("maxOffsetsPerTrigger", MAX_OFFSETS_PER_TRIGGER)
         .load()
         .select(F.from_json(F.col("value").cast("string"), schema).alias("j"))
         .select("j.*")
         .withColumn("event_ts", F.to_timestamp("event_time", TS_FORMAT)))

# 2. Window features per src_ip 
features = (flows
            .withWatermark("event_ts", WATERMARK)
            .groupBy(F.window("event_ts", WINDOW).alias("w"), "src_ip")
            .agg(
                F.count("*").alias("flows"),
                # distinct destination ports, client-side flows only (excludes server responses)
                F.size(F.collect_set(
                    F.when(F.col("src_port") >= 1024, F.col("dst_port")))).alias("client_dst_ports"),
                F.sum(F.when(F.col("dst_port").isin(21, 22), 1).otherwise(0)).alias("ftp_ssh_flows"),
                F.sum(F.when(F.col("label") != "BENIGN", 1).otherwise(0)).alias("attack_flows"),
                F.collect_set("label").alias("labels"),
            ))

# 3. Rules (priority order)
alerts = (features
          .withColumn("alert_type",
              F.when(F.col("client_dst_ports") >= PORT_SCAN_MIN_PORTS, "port_scan")
               .when((F.col("ftp_ssh_flows") >= BRUTE_FORCE_MIN_FLOWS) &
                     (F.col("ftp_ssh_flows") / F.col("flows") >= BRUTE_FORCE_MIN_RATIO), "brute_force")
               .when(F.col("flows") >= DOS_MIN_FLOWS, "dos"))
          .filter(F.col("alert_type").isNotNull())
          .select(
              F.concat_ws("_", "src_ip", F.date_format("w.start", "yyyyMMddHHmm")).alias("alert_id"),
              "alert_type",
              "src_ip",
              F.col("w.start").alias("window_start"),
              F.col("w.end").alias("window_end"),
              "flows", "client_dst_ports", "ftp_ssh_flows",
              "attack_flows", "labels",
              F.current_timestamp().alias("detected_at"),   
          ))

out = alerts.select(
    F.col("alert_id").alias("key"),
    F.to_json(F.struct(*[c for c in alerts.columns]),
              {"timestampFormat": TS_FORMAT}).alias("value"))

query = (out.writeStream
         .format("kafka")
         .option("kafka.bootstrap.servers", BOOTSTRAP)
         .option("topic", ALERT_TOPIC)
         .option("checkpointLocation", f"{CHECKPOINT_DIR}/detect")
         .outputMode("append")
         .queryName("detect")
         .start())

query.awaitTermination()