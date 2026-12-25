from pyspark.sql import SparkSession
from pyspark.sql import functions as F
from pyspark.sql.types import (StructType, StructField, StringType,
                               IntegerType, LongType)

BOOTSTRAP = "kafka:29092"
INPUT_TOPIC = "flows-input"
CLEAN_TOPIC = "flows-clean"
DLQ_TOPIC = "flows-dlq"
CHECKPOINT_DIR = "/opt/project/data/checkpoints"
WATERMARK = "10 minutes"
MAX_OFFSETS_PER_TRIGGER = 500  

spark = (SparkSession.builder
         .appName("clean_stream")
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
fields = [f.name for f in schema.fields]

raw = (spark.readStream
       .format("kafka")
       .option("kafka.bootstrap.servers", BOOTSTRAP)
       .option("subscribe", INPUT_TOPIC)
       .option("startingOffsets", "earliest")
       .option("maxOffsetsPerTrigger", MAX_OFFSETS_PER_TRIGGER)
       .load()
       .select(F.col("value").cast("string").alias("value")))

parsed = (raw
          .withColumn("j", F.from_json("value", schema))
          .withColumn("event_ts", F.try_to_timestamp(F.col("j.event_time"), F.lit("yyyy-MM-dd'T'HH:mm:ss'Z'")))
          .withColumn("error_reason", F.when(F.col("j.flow_uid").isNull(), "invalid_json")
               .when(F.col("j.src_ip").isNull(), "missing_src_ip")
               .when(F.col("event_ts").isNull(), "bad_timestamp")))
              
dlq = (parsed
       .filter(F.col("error_reason").isNotNull())
       .select(F.to_json(F.struct(
           F.col("error_reason"),
           F.col("value").alias("raw_value"))).alias("value")))                     

dlq_query = (dlq.writeStream
             .format("kafka")
             .option("kafka.bootstrap.servers", BOOTSTRAP)
             .option("topic", DLQ_TOPIC)
             .option("checkpointLocation", f"{CHECKPOINT_DIR}/clean_dlq")
             .outputMode("append")
             .queryName("dlq")
             .start())

clean = (parsed
         .filter(F.col("error_reason").isNull())
         .select("event_ts", *[F.col(f"j.{c}").alias(c) for c in fields])
         .withWatermark("event_ts", WATERMARK)       # rows older than the watermark are dropped
         .dropDuplicatesWithinWatermark(["flow_uid"])
         .select(F.col("flow_uid").alias("key"),
                 F.to_json(F.struct(*fields)).alias("value")))

clean_query = (clean.writeStream
               .format("kafka")
               .option("kafka.bootstrap.servers", BOOTSTRAP)
               .option("topic", CLEAN_TOPIC)
               .option("checkpointLocation", f"{CHECKPOINT_DIR}/clean_flows")
               .outputMode("append")
               .queryName("clean")
               .start())

spark.streams.awaitAnyTermination()          