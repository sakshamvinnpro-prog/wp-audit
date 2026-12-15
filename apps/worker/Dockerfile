# syntax=docker/dockerfile:1

FROM composer:2.8.8 AS composer-bin

FROM php:8.3-cli-alpine

ARG PHPCS_VERSION=3.13.6
ARG WPCS_VERSION=3.4.1
ARG PHPCS_INSTALLER_VERSION=1.2.1

RUN apk add --no-cache git unzip \
  && addgroup -S scanner \
  && adduser -S -G scanner scanner

COPY --from=composer-bin /usr/bin/composer /usr/bin/composer

WORKDIR /opt/phpcs

RUN COMPOSER_ALLOW_SUPERUSER=1 composer init --no-interaction --name="wp-audit/phpcs-runtime" \
  && COMPOSER_ALLOW_SUPERUSER=1 composer config allow-plugins.dealerdirect/phpcodesniffer-composer-installer true \
  && COMPOSER_ALLOW_SUPERUSER=1 composer require --no-interaction \
    "dealerdirect/phpcodesniffer-composer-installer:${PHPCS_INSTALLER_VERSION}" \
    "squizlabs/php_codesniffer:${PHPCS_VERSION}" \
    "wp-coding-standards/wpcs:${WPCS_VERSION}" \
  && /opt/phpcs/vendor/bin/phpcs -i \
  && rm -f /usr/bin/composer

ENV PATH="/opt/phpcs/vendor/bin:${PATH}"

COPY phpcs.xml /opt/phpcs/phpcs.xml
RUN tr -d '\r' < /opt/phpcs/phpcs.xml > /tmp/phpcs.xml \
  && mv /tmp/phpcs.xml /opt/phpcs/phpcs.xml \
  && chmod 0644 /opt/phpcs/phpcs.xml \
  && phpcs -e --standard=/opt/phpcs/phpcs.xml >/dev/null

COPY scan.sh /usr/local/bin/scan.sh
RUN tr -d '\r' < /usr/local/bin/scan.sh > /tmp/scan.sh \
  && mv /tmp/scan.sh /usr/local/bin/scan.sh \
  && chmod 0755 /usr/local/bin/scan.sh

WORKDIR /scan
USER scanner

ENTRYPOINT ["/usr/local/bin/scan.sh"]
CMD ["/scan"]
