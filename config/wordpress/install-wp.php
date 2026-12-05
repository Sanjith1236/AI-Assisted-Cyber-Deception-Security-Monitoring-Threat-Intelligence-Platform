<?php
// Idempotent one-time WordPress install (called by entrypoint.sh when the
// database has no site yet). Uses WORDPRESS_URL env when set.
if (is_readable('/var/www/html/wp-includes/version.php')) {
    require '/var/www/html/wp-load.php';
    if (function_exists('is_blog_installed') && is_blog_installed()) {
        exit(0);
    }
    define('WP_INSTALLING', true);
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    $url = getenv('WORDPRESS_URL') ?: 'http://${IP}:8080';
    wp_install('LogiTrans Global - Freight & Shipment Tracking',
               '${USER_NAME}', '${EMAIL_ID}', true, '',
               'LogiTrans_2026!');
    update_option('siteurl', $url);
    update_option('home', $url);
    fwrite(STDERR, "[install-wp] site installed at $url\n");
}
exit(0);
