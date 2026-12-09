<?php
/**
 * Plugin Name: Canary Monitor
 * Description: Phase 3 deception - alerts when canary files accessed
 */

// Register REST API endpoint for alerts
add_action('rest_api_init', function () {
    register_rest_route('canary/v1', '/alerts', [
        'methods'  => 'GET',
        'callback' => function () {
            $log = WP_CONTENT_DIR . '/canary-alerts.log';
            $lines = file_exists($log) ? file($log, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
            return rest_ensure_response(array_reverse($lines));
        },
        'permission_callback' => '__return_true',
    ]);

    register_rest_route('canary/v1', '/trigger', [
        'methods'  => 'POST',
        'callback' => function ($req) {
            $file   = preg_replace('/[^a-zA-Z0-9._-]/', '', $req->get_param('file'));
            $ip     = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
            $ua     = $_SERVER['HTTP_USER_AGENT'] ?? 'unknown';
            $entry  = date('c') . " | TRIGGER | file={$file} | ip={$ip} | ua={$ua}\n";
            file_put_contents(WP_CONTENT_DIR . '/canary-alerts.log', $entry, FILE_APPEND);
            return rest_ensure_response(['status' => 'logged', 'file' => $file]);
        },
        'permission_callback' => '__return_true',
    ]);
});

// Watch canary files via shutdown hook (checks access time)
add_action('shutdown', function () {
    $canaries = [
        ABSPATH . 'wp-config.php.bak',
        ABSPATH . '.git/config',
        WP_CONTENT_DIR . '/debug.log',
        ABSPATH . 'backup.tar.gz',
        ABSPATH . '.env',
    ];
    $log = WP_CONTENT_DIR . '/canary-alerts.log';
    foreach ($canaries as $f) {
        if (file_exists($f)) {
            $mtime = filemtime($f);
            $atime = fileatime($f);
            // If accessed (atime) newer than 60s ago and we haven't logged recently
            if ($atime > time() - 60) {
                $entry = date('c') . " | ACCESS | file=" . basename($f) . " | ip=" . ($_SERVER['REMOTE_ADDR'] ?? '?') . "\n";
                // Avoid duplicate within 60s
                $recent = @file_get_contents($log);
                if (strpos((string)$recent, basename($f) . ' | ip=' . ($_SERVER['REMOTE_ADDR'] ?? '?')) === false 
                    || substr_count((string)$recent, basename($f)) < 3) {
                    file_put_contents($log, $entry, FILE_APPEND);
                }
            }
        }
    }
});

// URL-based canary detection (works regardless of noatime mounts)
add_action('parse_request', function ($wp) {
    $uri = $_SERVER['REQUEST_URI'] ?? '';
    $canaries = ['wp-config.php.bak', '.git/config', '.env', 'backup.tar.gz', 'debug.log', 'wp-config.php_.bak'];
    foreach ($canaries as $c) {
        if (strpos($uri, $c) !== false) {
            $log = WP_CONTENT_DIR . '/canary-alerts.log';
            $entry = date('c') . " | TRIGGER | file={$c} | ip=" . ($_SERVER['REMOTE_ADDR'] ?? '?')
                   . " | ua=" . str_replace('|', '', $_SERVER['HTTP_USER_AGENT'] ?? '?') . "\n";
            file_put_contents($log, $entry, FILE_APPEND);
            break;
        }
    }
});
