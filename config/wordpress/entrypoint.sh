#!/bin/bash
set -e

if [ ! -f /usr/local/bin/wp ]; then
    curl --max-time 45 -o /usr/local/bin/wp https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar || true
    if [ -s /usr/local/bin/wp ]; then
        chmod +x /usr/local/bin/wp
    else
        rm -f /usr/local/bin/wp
    fi
fi

until bash -c "echo > /dev/tcp/${WORDPRESS_DB_HOST}/3306" 2>/dev/null; do
    echo "Waiting for MySQL..."
    sleep 2
done

if [ ! -f /var/www/html/wp-config.php ]; then
    cp /usr/src/wordpress/wp-config.php /var/www/html/wp-config.php
fi

if [ ! -f /var/www/html/wp-includes/version.php ]; then
    cp -r /usr/src/wordpress/* /var/www/html/
fi

if [ -f /usr/local/bin/install-wp.php ]; then
    php /usr/local/bin/install-wp.php || true
fi

if [ -f /usr/local/bin/setup-content.php ]; then
    php /usr/local/bin/setup-content.php || true
fi

exec apache2-foreground
