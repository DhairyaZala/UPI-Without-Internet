package com.demo.upimesh.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tiny fixed-window rate limiter (per key, per minute). Good enough to stop a single
 * client from hammering the RSA-decrypt path. Production: do this at the gateway / WAF
 * and use a shared store (Redis) so all replicas agree.
 */
@Service
public class RateLimiter {

    private static final long WINDOW_MS = 60_000;

    private static final class Window {
        long start;
        int count;
    }

    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    @Value("${upi.mesh.rate-limit-per-minute:120}")
    private int limitPerMinute;

    public boolean tryAcquire(String key) {
        long now = System.currentTimeMillis();
        Window w = windows.computeIfAbsent(key, k -> new Window());
        synchronized (w) {
            if (now - w.start >= WINDOW_MS) {
                w.start = now;
                w.count = 0;
            }
            w.count++;
            return w.count <= limitPerMinute;
        }
    }

    @Scheduled(fixedDelay = 120_000)
    public void evictStale() {
        long cutoff = System.currentTimeMillis() - 2 * WINDOW_MS;
        windows.entrySet().removeIf(e -> {
            synchronized (e.getValue()) {
                return e.getValue().start < cutoff;
            }
        });
    }
}
