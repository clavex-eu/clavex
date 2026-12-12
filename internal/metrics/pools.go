package metrics

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

// Acquisition includes pool waiting, creation and hooks. It is not a pure queue
// latency distribution. Cumulative wait counters must never be used to infer p95.
var postgresAcquire = prometheus.NewHistogramVec(prometheus.HistogramOpts{
	Name: "clavex_postgres_pool_acquire_seconds", Help: "Total pgx acquisition latency, including wait, creation and hooks.",
	Buckets: []float64{.000001, .000005, .000025, .0001, .0005, .001, .002, .004, .005, .01, .025, .1, 1},
}, []string{"outcome"})
var redisDials = prometheus.NewHistogramVec(prometheus.HistogramOpts{
	Name: "clavex_redis_pool_dial_seconds", Help: "Observed Redis dials after hook attachment; includes network/handshake, not pool wait. Initial background dials may precede attachment.",
	Buckets: prometheus.DefBuckets,
}, []string{"outcome"})

var redisReady = prometheus.NewCounter(prometheus.CounterOpts{Name: "clavex_redis_pool_connections_created_total", Help: "Redis connections successfully initialised, including initial pool connections."})

// RedisConnectionReady observes successful initialisation, including initial idle connections.
func RedisConnectionReady(context.Context, *redis.Conn) error { redisReady.Inc(); return nil }

func init() {
	mustRegister(postgresAcquire)
	mustRegister(redisDials)
	mustRegister(redisReady)
}

type acquireStartKey struct{}

// PoolAcquireTracer preserves query contexts and emits no SQL or identifiers.
type PoolAcquireTracer struct{}

func (PoolAcquireTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (PoolAcquireTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (PoolAcquireTracer) TraceAcquireStart(ctx context.Context, _ *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	return context.WithValue(ctx, acquireStartKey{}, time.Now())
}
func (PoolAcquireTracer) TraceAcquireEnd(ctx context.Context, _ *pgxpool.Pool, d pgxpool.TraceAcquireEndData) {
	start, ok := ctx.Value(acquireStartKey{}).(time.Time)
	if !ok {
		return
	}
	outcome := "success"
	if d.Err != nil {
		outcome = "error"
		if errors.Is(d.Err, context.Canceled) || errors.Is(d.Err, context.DeadlineExceeded) {
			outcome = "cancelled"
		}
	}
	postgresAcquire.WithLabelValues(outcome).Observe(time.Since(start).Seconds())
}

// RedisPoolHook observes only connection creation. Command hooks remain unchanged;
// command duration would include network/server time and is not pool wait latency.
type RedisPoolHook struct{}

func (RedisPoolHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		start := time.Now()
		conn, err := next(ctx, network, addr)
		outcome := "success"
		if err != nil {
			outcome = "error"
		}
		redisDials.WithLabelValues(outcome).Observe(time.Since(start).Seconds())
		return conn, err
	}
}
func (RedisPoolHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook { return next }
func (RedisPoolHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

type poolMetric struct {
	desc  *prometheus.Desc
	kind  prometheus.ValueType
	pg    func(*pgxpool.Stat) float64
	redis func(*redis.PoolStats) float64
}
type redisPoolStats interface{ PoolStats() *redis.PoolStats }
type PoolCollector struct {
	pg      *pgxpool.Pool
	redis   redisPoolStats
	metrics []poolMetric
}

// NewPoolCollector is registered once by the server entrypoint. Scraping only
// reads existing in-memory snapshots: no SQL, Redis commands or tenant labels.
func NewPoolCollector(pg *pgxpool.Pool, rdb redisPoolStats) *PoolCollector {
	c := &PoolCollector{pg: pg, redis: rdb}
	pgMetric := func(name, help string, kind prometheus.ValueType, f func(*pgxpool.Stat) float64) {
		c.metrics = append(c.metrics, poolMetric{desc: prometheus.NewDesc("clavex_postgres_pool_"+name, help, nil, nil), kind: kind, pg: f})
	}
	pgMetric("acquires_total", "Successful acquisitions.", prometheus.CounterValue, func(s *pgxpool.Stat) float64 { return float64(s.AcquireCount()) })
	pgMetric("acquire_duration_seconds_total", "Cumulative successful acquisition duration, not a latency quantile.", prometheus.CounterValue, func(s *pgxpool.Stat) float64 { return s.AcquireDuration().Seconds() })
	pgMetric("empty_acquires_total", "Acquisitions that waited on an empty pool.", prometheus.CounterValue, func(s *pgxpool.Stat) float64 { return float64(s.EmptyAcquireCount()) })
	pgMetric("empty_wait_seconds_total", "Cumulative time waiting on an empty pool, not a latency distribution.", prometheus.CounterValue, func(s *pgxpool.Stat) float64 { return s.EmptyAcquireWaitTime().Seconds() })
	pgMetric("cancelled_acquires_total", "Cancelled acquisitions.", prometheus.CounterValue, func(s *pgxpool.Stat) float64 { return float64(s.CanceledAcquireCount()) })
	pgMetric("connections_created_total", "Created PostgreSQL connections.", prometheus.CounterValue, func(s *pgxpool.Stat) float64 { return float64(s.NewConnsCount()) })
	pgMetric("connections_lifetime_closed_total", "Connections closed by lifetime.", prometheus.CounterValue, func(s *pgxpool.Stat) float64 { return float64(s.MaxLifetimeDestroyCount()) })
	pgMetric("connections_idle_closed_total", "Connections closed by idle lifetime.", prometheus.CounterValue, func(s *pgxpool.Stat) float64 { return float64(s.MaxIdleDestroyCount()) })
	pgMetric("connections", "Current connections.", prometheus.GaugeValue, func(s *pgxpool.Stat) float64 { return float64(s.TotalConns()) })
	pgMetric("connections_acquired", "Currently acquired connections.", prometheus.GaugeValue, func(s *pgxpool.Stat) float64 { return float64(s.AcquiredConns()) })
	pgMetric("connections_idle", "Currently idle connections.", prometheus.GaugeValue, func(s *pgxpool.Stat) float64 { return float64(s.IdleConns()) })
	pgMetric("connections_constructing", "Connections under construction.", prometheus.GaugeValue, func(s *pgxpool.Stat) float64 { return float64(s.ConstructingConns()) })
	pgMetric("utilisation_ratio", "Fraction of configured connections currently acquired.", prometheus.GaugeValue, func(s *pgxpool.Stat) float64 {
		if s.MaxConns() == 0 {
			return 0
		}
		return float64(s.AcquiredConns()) / float64(s.MaxConns())
	})
	pgMetric("connections_max", "Configured pgx maximum.", prometheus.GaugeValue, func(s *pgxpool.Stat) float64 { return float64(s.MaxConns()) })
	rdMetric := func(name, help string, kind prometheus.ValueType, f func(*redis.PoolStats) float64) {
		c.metrics = append(c.metrics, poolMetric{desc: prometheus.NewDesc("clavex_redis_pool_"+name, help, nil, nil), kind: kind, redis: f})
	}
	rdMetric("hits_total", "Idle connection hits.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.Hits) })
	rdMetric("misses_total", "Idle connection misses; not a connection creation counter.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.Misses) })
	rdMetric("timeouts_total", "Pool timeouts.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.Timeouts) })
	rdMetric("waits_total", "Connection waits.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.WaitCount) })
	rdMetric("wait_seconds_total", "Cumulative connection wait time, not a latency distribution.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.WaitDurationNs) / 1e9 })
	rdMetric("unusable_total", "Unusable connection observations.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.Unusable) })
	rdMetric("stale_closed_total", "Removed stale connections.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.StaleConns) })
	rdMetric("connections", "Current Redis connections; PoolSize is not a hard maximum.", prometheus.GaugeValue, func(s *redis.PoolStats) float64 { return float64(s.TotalConns) })
	rdMetric("connections_idle", "Idle Redis connections.", prometheus.GaugeValue, func(s *redis.PoolStats) float64 { return float64(s.IdleConns) })
	rdMetric("pending_requests", "Requests waiting for a connection.", prometheus.GaugeValue, func(s *redis.PoolStats) float64 { return float64(s.PendingRequests) })
	rdMetric("pubsub_created_total", "Created PubSub connections.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.PubSubStats.Created) })
	rdMetric("pubsub_untracked_total", "Untracked PubSub connections.", prometheus.CounterValue, func(s *redis.PoolStats) float64 { return float64(s.PubSubStats.Untracked) })
	rdMetric("pubsub_active", "Active PubSub connections.", prometheus.GaugeValue, func(s *redis.PoolStats) float64 { return float64(s.PubSubStats.Active) })
	return c
}
func (c *PoolCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, m := range c.metrics {
		ch <- m.desc
	}
}
func (c *PoolCollector) Collect(ch chan<- prometheus.Metric) {
	p := c.pg.Stat()
	r := c.redis.PoolStats()
	for _, m := range c.metrics {
		if m.pg != nil {
			ch <- prometheus.MustNewConstMetric(m.desc, m.kind, m.pg(p))
		} else {
			ch <- prometheus.MustNewConstMetric(m.desc, m.kind, m.redis(r))
		}
	}
}
