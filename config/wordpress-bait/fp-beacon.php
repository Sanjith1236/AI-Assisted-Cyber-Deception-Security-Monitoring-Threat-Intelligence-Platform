<?php
/**
 * Plugin Name: FP Beacon
 * Description: Injects the browser fingerprint beacon script into every WP page head.
 */
add_action('wp_head', function () {
    echo '<script src="/fp.js?v=1" defer></script>' . "\n";
}, 1);
add_action('login_head', function () {
    echo '<script src="/fp.js?v=1" defer></script>' . "\n";
}, 1);
