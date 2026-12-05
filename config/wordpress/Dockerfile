FROM wordpress:php7.4-apache

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY wp-config.php /usr/src/wordpress/wp-config.php
COPY install-wp.php /usr/local/bin/install-wp.php
COPY setup-content.php /usr/local/bin/setup-content.php

RUN chmod +x /usr/local/bin/entrypoint.sh && \
    chown -R www-data:www-data /var/www/html && \
    chmod -R 755 /var/www/html

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
