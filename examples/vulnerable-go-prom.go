package main

import (
	"net/http"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// MG001: Go Prometheus CounterVec with unbounded session_id label
var reqCounter = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "go_http_requests_total",
	Help: "Total HTTP requests",
}, []string{"method", "session_id"})

func handler(w http.ResponseWriter, r *http.Request) {
	// MG002: Raw r.URL.Path passed to WithLabelValues
	reqCounter.WithLabelValues(r.Method, r.URL.Path).Inc()
	w.WriteHeader(http.StatusOK)
}
