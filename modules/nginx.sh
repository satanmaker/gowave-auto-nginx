#!/usr/bin/env bash
# modules/nginx.sh - NGINX Stream SNI demultiplexing, TLS termination, and cover fallback
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -f "$SCRIPT_DIR/modules/os.sh" ]]; then
    source "$SCRIPT_DIR/modules/os.sh"
fi

ACME_WEBROOT="${ACME_WEBROOT:-/var/www/gowave-acme}"
COVER_REALITY_ROOT="${COVER_REALITY_ROOT:-/var/www/gowave-auto-nginx/cover-reality}"
COVER_ACCESS_LOG="${COVER_ACCESS_LOG:-/var/log/nginx/gowave-cover-access.log}"
COVER_ACCENT="${GOWAVE_COVER_ACCENT:-#0f6b5c}"
COVER_ACCENT2="${GOWAVE_COVER_ACCENT2:-#14876f}"
COVER_SOFT="${GOWAVE_COVER_SOFT:-#e7f3ee}"
COVER_HEADLINE="${GOWAVE_COVER_HEADLINE:-Plan the work, keep the context, move on.}"
COVER_LEDE="${GOWAVE_COVER_LEDE:-Projects, notes and next steps in one calm place, with just enough structure to keep everyone oriented.}"

# Legacy read-only candidate: the registrable domain of a transport domain, as the
# installer used to guess it. Nothing decides a cover site from this any more --
# the last-two-label rule names whatever zone a transport happens to sit in, so
# a panel hosted in a zone it does not own asked for a certificate it could never
# pass. It stays for migration readback, which shows the old value as evidence
# and waits for confirmation instead of adopting it.
derive_cover_domain() {
    local panel_domain="${1:-}"
    local labels
    [[ -n "$panel_domain" ]] || return 0
    IFS='.' read -r -a labels <<< "${panel_domain%.}"
    local count="${#labels[@]}"
    if [[ "$count" -lt 3 ]]; then
        return 0
    fi
    printf '%s.%s\n' "${labels[count - 2]}" "${labels[count - 1]}"
}

# Cover-site brand is the site label of the deployment domain, so the cover
# names itself after its own domain instead of shipping a placeholder.
cover_brand_from_domain() {
    local domain="${1:-}"
    local labels label word out=""
    [[ -n "$domain" ]] || return 0
    IFS='.' read -r -a labels <<< "${domain%.}"
    local count="${#labels[@]}"
    if [[ "$count" -ge 3 ]]; then
        label="${labels[count - 2]}"
    else
        label="${labels[0]}"
    fi
    label="${label//-/ }"
    for word in $label; do
        out+="${word^} "
    done
    printf '%s\n' "${out% }"
}

# The www alias of the cover domain is a name of its own, not an assumption: a
# record that points at another host would make HTTP-01 answer somewhere else.
# GOWAVE_COVER_WWW carries the operator's choice, and an unreadable value is
# refused instead of defaulting to a name nobody selected.
cover_alias_enabled() {
    case "${GOWAVE_COVER_WWW:-no}" in
        y|Y|yes|YES|true|1) printf 'yes\n' ;;
        ''|n|N|no|NO|false|0) printf 'no\n' ;;
        *)
            echo "Error: GOWAVE_COVER_WWW must be yes or no, not '${GOWAVE_COVER_WWW}'." >&2
            return 1
            ;;
    esac
}

# Every name the cover site answers to. Certificates, port 80, the stream map
# and the cover vhost all read this list, so a selected alias cannot reach one
# of them and miss another.
cover_site_names() {
    local cover_domain="${1:-}"
    local alias
    [[ -n "$cover_domain" ]] || return 0
    alias=$(cover_alias_enabled) || return 1
    printf '%s\n' "$cover_domain"
    if [[ "$alias" == "yes" ]]; then
        printf 'www.%s\n' "$cover_domain"
    fi
}

# ACME validates the cover names over port 80 on this host, so each one is only
# usable when its own record resolves here. A host that advertises IPv6 passes
# its address too: an AAAA that points elsewhere sends that client's challenge
# to another machine, and a name published only over IPv4 while the host has an
# AAAA of its own is the same hole from the other side. Each name that does not
# match is printed, one per line, so the refusal can point at the record an
# operator has to fix instead of blaming the pair.
cover_domains_not_resolving() {
    local cover_domain="${1:-}"
    local server_ip="${2:-}"
    local server_ipv6="${3:-}"
    local name names resolved resolved6
    [[ -n "$cover_domain" ]] || return 0
    names=$(cover_site_names "$cover_domain") || return 1
    while IFS= read -r name; do
        [[ -n "$name" ]] || continue
        resolved=$(getent ahostsv4 "$name" 2>/dev/null | awk 'NR==1 {print $1}')
        if [[ -z "$server_ip" || "$resolved" != "$server_ip" ]]; then
            printf '%s\n' "$name"
            continue
        fi
        if [[ -n "$server_ipv6" ]]; then
            resolved6=$(getent ahostsv6 "$name" 2>/dev/null | awk 'NR==1 {print $1}')
            if [[ -z "$resolved6" || "$resolved6" != "$server_ipv6" ]]; then
                printf '%s\n' "$name"
            fi
        fi
    done <<< "$names"
}

cover_domains_resolve_here() {
    local cover_domain="${1:-}"
    local server_ip="${2:-}"
    local server_ipv6="${3:-}"
    [[ -n "$cover_domain" && -n "$server_ip" ]] || return 1
    [[ -z "$(cover_domains_not_resolving "$cover_domain" "$server_ip" "$server_ipv6")" ]]
}

# The single cover-site decision: the domain to use on stdout, nothing when the
# operator selected none, and a reason on stderr either way. The domain is an
# owned name from GOWAVE_COVER_DOMAIN -- the documented non-interactive input,
# which the wizard sets from the reviewed plan. There is no suffix fallback: a
# deployment that names no cover domain serves no cover site rather than asking
# for a certificate for a zone it may not own.
cover_domain_for() {
    local panel_domain="${1:-}"
    local server_ip="${2:-}"
    local server_ipv6="${3:-}"
    local cover_domain="${GOWAVE_COVER_DOMAIN:-}"
    local panel_name unresolved
    if [[ -z "$cover_domain" ]]; then
        return 0
    fi
    cover_domain="${cover_domain,,}"
    cover_domain="${cover_domain%.}"
    if [[ ! "$cover_domain" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]; then
        echo "Error: GOWAVE_COVER_DOMAIN '$cover_domain' is not a fully qualified domain name." >&2
        return 1
    fi
    panel_name="${panel_domain,,}"
    panel_name="${panel_name%.}"
    if [[ -n "$panel_name" && "$cover_domain" == "$panel_name" ]]; then
        echo "Error: the cover domain and the Panel domain are the same name; the Panel keeps its own route." >&2
        return 1
    fi
    unresolved=$(cover_domains_not_resolving "$cover_domain" "$server_ip" "$server_ipv6") || return 1
    if [[ -n "$unresolved" ]]; then
        if [[ "$unresolved" == *$'\n'* ]]; then
            echo "Cover domain disabled — ${unresolved//$'\n'/ } do not resolve to ${server_ip:-this host}${server_ipv6:+ ($server_ipv6)}, so HTTP-01 would fail." >&2
        else
            echo "Cover domain disabled — $unresolved does not resolve to ${server_ip:-this host}${server_ipv6:+ ($server_ipv6)}, so HTTP-01 would fail." >&2
        fi
        return 0
    fi
    printf '%s\n' "$cover_domain"
}

# Copy the cover template into the webroot and substitute its placeholders.
# Files are rewritten through temporary siblings so a reader never sees a
# half-rendered page.
render_cover_site() {
    local cover_root="$1"
    local domain="${2:-}"
    local source_dir="$SCRIPT_DIR/assets/cover-sites/cover-reality"

    [[ -d "$cover_root" ]] || mkdir -p "$cover_root" || return 1
    # The Node receives the template in its payload instead of a checkout, so
    # a missing source directory means "render what is already in the webroot".
    if [[ -d "$source_dir" ]]; then
        cp -r "$source_dir/." "$cover_root/" || return 1
    fi
    chmod -R 0755 "$cover_root" 2>/dev/null || true

    local brand="${GOWAVE_COVER_BRAND:-}"
    if [[ -z "$brand" ]]; then
        brand=$(cover_brand_from_domain "$domain")
    fi
    brand="${brand//&/}"
    brand="${brand//|/}"

    local file tmp
    while IFS= read -r file; do
        tmp="$file.tmp.$$"
        if ! sed -e "s|{{BRAND}}|$brand|g" \
                 -e "s|{{ACCENT2}}|$COVER_ACCENT2|g" \
                 -e "s|{{ACCENT}}|$COVER_ACCENT|g" \
                 -e "s|{{SOFT}}|$COVER_SOFT|g" \
                 -e "s|{{HOME_HEADLINE}}|$COVER_HEADLINE|g" \
                 -e "s|{{HOME_LEDE}}|$COVER_LEDE|g" \
                 "$file" > "$tmp"; then
            rm -f "$tmp"
            echo "Error: failed to render $file" >&2
            return 1
        fi
        chmod 0644 "$tmp" && mv "$tmp" "$file" || { rm -f "$tmp"; return 1; }
    done < <(find "$cover_root" -type f \( -name '*.html' -o -name '*.css' -o -name '*.svg' \) -print)

    if grep -rq '{{' "$cover_root" --include='*.html' --include='*.css' --include='*.svg'; then
        echo "Error: cover site still contains unrendered placeholders under $cover_root" >&2
        return 1
    fi
    echo "Rendered cover site for ${domain:-unknown domain} into $cover_root."
}

ensure_nginx_stream_block() {
    local nginx_conf="${1:-/etc/nginx/nginx.conf}"
    if [[ ! -f "$nginx_conf" ]]; then
        return 0
    fi

    if [[ "$(id -u)" -eq 0 ]] || [[ -w "/etc/nginx" ]]; then
        mkdir -p /etc/nginx/stream-enabled || return 1
    fi

    if ! grep -q 'stream-enabled' "$nginx_conf"; then
        echo "Injecting top-level stream block into $nginx_conf..."
        # Wrap outside http {}
        cat >> "$nginx_conf" <<'EOF' || return 1

# Managed by GoWave Auto NGINX: Stream SNI Multiplexer
stream {
    include /etc/nginx/stream-enabled/*.conf;
}
EOF
    fi

    # Ensure libnginx-mod-stream is loaded if dynamic modules are used
    if [[ "$(id -u)" -eq 0 ]] || [[ -w "/etc/nginx/modules-enabled" ]]; then
        if [[ -d /etc/nginx/modules-enabled ]] && [[ ! -f /etc/nginx/modules-enabled/50-mod-stream.conf ]]; then
            if [[ -f /usr/lib/nginx/modules/ngx_stream_module.so ]]; then
                echo "load_module modules/ngx_stream_module.so;" > /etc/nginx/modules-enabled/50-mod-stream.conf || return 1
            fi
        fi
    fi
}

generate_stream_config() {
    local panel_domain="$1"
    local reality_domain="$2"
    local out_file="${3:-/etc/nginx/stream-enabled/gowave-stream.conf}"
    local if_inet6="${4:-/proc/net/if_inet6}"
    local vision_domain="${5:-${VISION_DOMAIN:-}}"
    local cover_domain="${6:-}"
    local install_mode="${7:-${GOWAVE_INSTALL_MODE:-all-in-one}}"

    mkdir -p "$(dirname "$out_file")" || return 1

    local listen_v6=""
    if check_kernel_ipv6 "$if_inet6" 2>/dev/null; then
        listen_v6="listen [::]:443 so_keepalive=on;"
    fi

    # Panel-only has no traffic plane to route to: the Panel name keeps its
    # listener, while the REALITY name and every unknown name reach the
    # cover site instead of a closed 8443/8444 port.
    local vision_entry="" reality_entry="" default_backend="127.0.0.1:8443"
    if [[ "$install_mode" == "panel-only" ]]; then
        reality_entry="    $reality_domain 127.0.0.1:9443;"
        default_backend="127.0.0.1:9443"
    else
        reality_entry="    $reality_domain 127.0.0.1:8443;"
        if [[ -n "$vision_domain" ]]; then
            vision_entry="    $vision_domain 127.0.0.1:8444;"
        fi
    fi

    # The cover domain terminates on the cover listener directly: no reason
    # to expose an Xray fingerprint on a name that is meant to look like a
    # plain static website. The alias is selected, not assumed, so the map
    # carries exactly the names the certificate was issued for.
    local cover_entry="" cover_name
    if [[ -n "$cover_domain" ]]; then
        while IFS= read -r cover_name; do
            [[ -n "$cover_name" ]] || continue
            cover_entry+="    $cover_name 127.0.0.1:9443;"$'\n'
        done < <(cover_site_names "$cover_domain")
    fi

    cat > "$out_file" <<EOF || return 1
# Managed by GoWave Auto NGINX: Port 443 Stream SNI Router
# The edge log is the operator's own view of this layer: one line per
# connection, naming the SNI the client sent and where it came from. The Panel
# and the transport locations below keep their logging off, so this file names
# edge connections rather than every proxied request.
log_format gowave_edge '\$ssl_preread_server_name \$ssl_preread_protocol \$remote_addr \$server_port \$time_iso8601';
access_log /var/log/nginx/gowave-edge-access.log gowave_edge;
map \$ssl_preread_server_name \$sni_backend {
    $panel_domain 127.0.0.1:7443;
$reality_entry
$vision_entry
$cover_entry
    default $default_backend;
}

server {
    listen 443 so_keepalive=on;
    $listen_v6
    ssl_preread on;
    proxy_protocol on;
    proxy_timeout 1h;
    proxy_connect_timeout 5s;
    proxy_pass \$sni_backend;
}
EOF
    echo "Generated $out_file."
}

generate_bootstrap_acme_vhost() {
    local panel_domain="$1"
    local reality_domain="$2"
    local out_file="${3:-/etc/nginx/conf.d/00-bootstrap-acme.conf}"
    local if_inet6="${4:-/proc/net/if_inet6}"
    local vision_domain="${5:-}"
    local cover_domain="${6:-}"
    local default_listener="${7:-yes}"

    mkdir -p "$(dirname "$out_file")" || return 1
    if [[ "$(id -u)" -eq 0 ]] || [[ -w "/var/www" ]]; then
        mkdir -p "$ACME_WEBROOT" || return 1
        chmod 0755 "$ACME_WEBROOT" 2>/dev/null || true
    fi

    local listen_v4="listen 80;" listen_v6=""
    if [[ "$default_listener" == yes ]]; then
        listen_v4="listen 80 default_server;"
    fi
    if check_kernel_ipv6 "$if_inet6" 2>/dev/null; then
        listen_v6="listen [::]:80;"
        if [[ "$default_listener" == yes ]]; then
            listen_v6="listen [::]:80 default_server;"
        fi
    fi

    local server_names="$panel_domain $reality_domain"
    if [[ -n "$vision_domain" ]]; then
        server_names="$server_names $vision_domain"
    fi
    if [[ -n "$cover_domain" ]]; then
        local cover_name
        while IFS= read -r cover_name; do
            [[ -n "$cover_name" ]] || continue
            server_names="$server_names $cover_name"
        done < <(cover_site_names "$cover_domain")
    fi

    cat > "$out_file" <<EOF || return 1
# Managed by GoWave Auto NGINX: Bootstrap ACME
log_format gowave_bootstrap_refusal 'refusal \$status';
server {
    $listen_v4
    $listen_v6
    server_name $server_names;
    access_log off;
    error_log /dev/null;

    location /.well-known/acme-challenge/ {
        root $ACME_WEBROOT;
    }

    location / {
        access_log /var/log/nginx/gowave-http-refusal.log gowave_bootstrap_refusal;
        return 444;
    }
}
EOF
}

generate_production_http_vhost() {
    local panel_domain="$1"
    local reality_domain="$2"
    local out_file="${3:-/etc/nginx/conf.d/gowave-http.conf}"
    local if_inet6="${4:-/proc/net/if_inet6}"
    local vision_domain="${5:-}"
    local cover_domain="${6:-}"

    mkdir -p "$(dirname "$out_file")" || return 1
    if [[ "$(id -u)" -eq 0 ]] || [[ -w "/var/www" ]]; then
        mkdir -p "$ACME_WEBROOT" || return 1
        chmod 0755 "$ACME_WEBROOT" 2>/dev/null || true
    fi

    local listen_v6=""
    if check_kernel_ipv6 "$if_inet6" 2>/dev/null; then
        listen_v6="listen [::]:80 default_server;"
    fi

    local server_names="$panel_domain $reality_domain"
    local redirect_regex="${panel_domain}|${reality_domain}"
    if [[ -n "$vision_domain" ]]; then
        server_names="$server_names $vision_domain"
        redirect_regex="${redirect_regex}|${vision_domain}"
    fi
    if [[ -n "$cover_domain" ]]; then
        # The redirect must name the same set the certificate covers: an alias
        # that was not selected falls through to the 444 refusal instead of
        # pointing a browser at a name this host has no certificate for.
        local cover_name cover_regex
        while IFS= read -r cover_name; do
            [[ -n "$cover_name" ]] || continue
            cover_regex="${cover_name//./\\.}"
            server_names="$server_names $cover_name"
            redirect_regex="${redirect_regex}|${cover_regex}"
        done < <(cover_site_names "$cover_domain")
    fi

    cat > "$out_file" <<EOF || return 1
# Managed by GoWave Auto NGINX: Port 80 ACME Challenge & Redirects
log_format gowave_http_refusal 'refusal \$status';
server {
    listen 80 default_server;
    $listen_v6
    server_name $server_names;
    set \$gowave_http_refused 0;
    access_log /var/log/nginx/gowave-http-refusal.log gowave_http_refusal if=\$gowave_http_refused;
    error_log /dev/null;

    location /.well-known/acme-challenge/ {
        root $ACME_WEBROOT;
    }

    location / {
        if (\$host ~* ^(${redirect_regex})\$) {
            return 301 https://\$host\$request_uri;
        }
        set \$gowave_http_refused 1;
        return 444;
    }
}
EOF
    echo "Generated $out_file."
}

verify_acme_certificate() {
    local domain="$1"
    local live_dir="${2:-/etc/letsencrypt/live/$domain}"

    local fullchain="$live_dir/fullchain.pem"
    local privkey="$live_dir/privkey.pem"

    if [[ ! -s "$fullchain" ]]; then
        echo "Error: Certificate fullchain missing or empty: $fullchain" >&2
        return 1
    fi
    if [[ ! -s "$privkey" ]]; then
        echo "Error: Private key missing or empty: $privkey" >&2
        return 1
    fi

    # Check certificate validity, hostname/SAN and remaining lifetime.
    if ! openssl x509 -checkend 86400 -noout -in "$fullchain" >/dev/null 2>&1; then
        echo "Error: Certificate $fullchain is expired or not valid within 24 hours" >&2
        return 1
    fi
    # OpenSSL builds differ in whether -checkhost reports a mismatch via
    # the exit status. Inspect the explicit result text as well, and fail
    # closed unless the requested hostname is positively confirmed.
    local host_check
    if ! host_check=$(openssl x509 -checkhost "$domain" -noout -in "$fullchain" 2>&1); then
        echo "Error: Certificate SAN/CN does not cover $domain." >&2
        return 1
    fi
    if [[ "$host_check" != "Hostname $domain does match certificate" ]]; then
        echo "Error: Certificate SAN/CN does not cover $domain." >&2
        return 1
    fi

    # Check certificate cryptographically matches private key
    local cert_pk
    local key_pk
    cert_pk=$(openssl x509 -noout -pubkey -in "$fullchain" 2>/dev/null || true)
    key_pk=$(openssl pkey -pubout -in "$privkey" 2>/dev/null || true)
    if [[ -z "$cert_pk" || "$cert_pk" != "$key_pk" ]]; then
        echo "Error: Certificate and private key do not cryptographically match for $domain" >&2
        return 1
    fi

    echo "ACME certificate verification PASSED for $domain."
    return 0
}

# Retained strictly for mock / offline testing harness environments
ensure_tls_cert() {
    local domain="$1"
    local live_dir="${2:-/etc/letsencrypt/live/$domain}"
    if [[ ! -f "$live_dir/fullchain.pem" || ! -f "$live_dir/privkey.pem" ]]; then
        echo "Creating self-signed test TLS certificate for mock environment: $domain..."
        mkdir -p "$live_dir"
        openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
            -keyout "$live_dir/privkey.pem" \
            -out "$live_dir/fullchain.pem" \
            -subj "/CN=$domain" 2>/dev/null || true
    fi
}

generate_panel_https_vhost() {
    local panel_domain="$1"
    local out_file="${2:-/etc/nginx/conf.d/gowave-panel.conf}"
    local nginx_bin="${3:-nginx}"
    # The lineage directory is an argument, not a derivation: a host whose
    # certificate name carries a suffix serves from that lineage, and the
    # /etc/letsencrypt/live/<domain> this used to spell would not exist there.
    local live_dir="${4:-/etc/letsencrypt/live/$panel_domain}"
    local compat_enabled="${5:-1}"

    mkdir -p "$(dirname "$out_file")" || return 1
    local listen_directive
    listen_directive=$(render_nginx_listen_ssl_http2 "127.0.0.1:7443" "proxy_protocol" "$nginx_bin") || return 1

    # The Panel reads a client address from any of these headers before it falls
    # back to the socket (internal/httpx.ClientIP), and the first one it finds
    # wins. Two are set from $remote_addr below; the rest have to be emptied,
    # because a header NGINX forwards untouched is an address the client chose.
    local client_ip_clears=""
    local trusted_header
    for trusted_header in X-Remnawave-Real-IP X-Client-IP CF-Connecting-IP \
                          Fastly-Client-Ip True-Client-Ip X-Cluster-Client-IP \
                          X-Forwarded Forwarded-For; do
        client_ip_clears+="        proxy_set_header ${trusted_header} \"\";"$'\n'
    done

    cat > "$out_file" <<EOF || return 1
# Managed by GoWave Auto NGINX: Panel HTTPS Listener & Transports
log_format gowave_panel_refusal 'refusal \$status';
# One classification for the subscription route: a messenger or crawler that
# fetches a pasted link is answered empty, every other caller keeps the Panel's
# own decision. An absent header stays on the default branch, so the Panel's own
# refusal is still what the client observes.
map \$http_user_agent \$gowave_sub_ua_class {
    default                client;
    ~*telegrambot          preview;
    ~*whatsapp             preview;
    ~*facebookexternalhit  preview;
    ~*slackbot             preview;
    ~*discordbot           preview;
    ~*twitterbot           preview;
    ~*googlebot            preview;
    ~*bingbot              preview;
    ~*yandex(bot|images)   preview;
    ~*applebot             preview;
    ~*ahrefsbot            preview;
    ~*semrushbot           preview;
}

# Judged on the raw request target: \$uri is already normalised and decoded, so a
# dot segment or an encoded separator cannot be observed there. First match wins.
# The counted pattern is quoted because braces are block delimiters to the parser.
# The first segment is the shortUuid, which the Panel issues from the base64url
# alphabet: an upper-case letter or an underscore belongs to a real identifier, so
# refusing it would close the edge to every subscription link the product prints.
# Only the clientType segment is spelled in lower case.
map \$request_uri \$gowave_sub_path_bad {
    default                                            0;
    "~^/api/sub/[A-Za-z0-9_-]+/[a-z0-9-]{17,}"         1;
    ~^/api/sub/[A-Za-z0-9_-]*(/[a-z0-9-]+)?/?(\?.*)?\$ 0;
    ~^/api/sub/                                        1;
}

server {
    $listen_directive
    server_name $panel_domain;
    server_tokens off;
    set \$gowave_panel_refused 0;
    access_log /var/log/nginx/gowave-http-refusal.log gowave_panel_refusal if=\$gowave_panel_refused;
    error_log /dev/null;

    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;

    ssl_certificate $live_dir/fullchain.pem;
    ssl_certificate_key $live_dir/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    # Server level, so a raw target that normalises out of the prefix is still
    # refused, and nothing reaches the Panel.
    if (\$gowave_sub_path_bad) {
        set \$gowave_panel_refused 1;
        return 444;
    }

    # Subscriptions: the payload embeds credentials, so it is never cached and
    # never indexed; the request line carries the shortUuid and stays out of the
    # access log.
    location ^~ /api/sub/ {
        access_log /var/log/nginx/gowave-http-refusal.log gowave_panel_refusal if=\$gowave_panel_refused;
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
${client_ip_clears}
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header User-Agent \$http_user_agent;
        add_header Cache-Control "no-store, private" always;
        add_header X-Robots-Tag "noindex, nofollow, noarchive, nosnippet" always;
        if (\$gowave_sub_ua_class = preview) {
            return 204;
        }
    }

    # GoWave REST API
    location ^~ /api/ {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
${client_ip_clears}
        proxy_set_header X-Forwarded-Proto https;
    }

    # Scanner targets: a closed, anchored set that no GoWave route and no
    # dashboard asset occupies. A broad dotfile rule is deliberately avoided, so
    # a future .well-known path or hashed asset is not shadowed.
    location ~* ^/(?:\.env|\.git|\.ds_store|wp-login\.php|wp-admin|phpmyadmin|server-status|actuator)(/|\$) {
        set \$gowave_panel_refused 1;
        return 444;
    }

    # GoWave Web UI Frontend
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
${client_ip_clears}
        proxy_set_header X-Forwarded-Proto https;
    }

    # Inbound: VLESS XHTTP TLS
    location ^~ /xhttp-down/ {
        grpc_pass grpc://127.0.0.1:10001;
        client_max_body_size 0;
        client_body_timeout 1h;
        grpc_read_timeout 1h;
        grpc_send_timeout 1h;
        grpc_set_header Connection "";
        grpc_set_header Host \$host;
        grpc_set_header X-Real-IP \$remote_addr;
        grpc_set_header X-Forwarded-For \$remote_addr;
${client_ip_clears//proxy_set_header/grpc_set_header}
        access_log off;
    }
EOF
    if [[ "$compat_enabled" == "1" ]]; then
        cat >> "$out_file" <<EOF || return 1

    # Inbound: VLESS WebSocket TLS
    location = /ws {
        proxy_pass http://127.0.0.1:10002;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
${client_ip_clears}
        access_log off;
    }

    # Inbound: Trojan gRPC TLS
    location /trojan-grpc {
        grpc_pass grpc://127.0.0.1:10003;
        client_max_body_size 0;
        grpc_read_timeout 1h;
        grpc_send_timeout 1h;
        client_body_timeout 1h;
        grpc_set_header Connection "";
        grpc_set_header Host \$host;
        grpc_set_header X-Real-IP \$remote_addr;
        grpc_set_header X-Forwarded-For \$remote_addr;
${client_ip_clears//proxy_set_header/grpc_set_header}
        access_log off;
    }
EOF
    fi
    printf '}\n' >> "$out_file" || return 1
    sync "$out_file" 2>/dev/null || true
    echo "Generated $out_file."
}

generate_cover_vhost() {
    local reality_domain="$1"
    local out_file="${2:-/etc/nginx/conf.d/gowave-cover.conf}"
    local nginx_bin="${3:-nginx}"
    local cover_root="${4:-$COVER_REALITY_ROOT}"
    local cover_domain="${5:-}"
    # Same reason as the panel vhost: the REALITY certificate can live in a
    # lineage named differently from the name it covers.
    local live_dir="${6:-/etc/letsencrypt/live/$reality_domain}"

    mkdir -p "$(dirname "$out_file")" || return 1
    if [[ "$(id -u)" -eq 0 ]] || [[ -w "/var/www" ]] || [[ -w "$(dirname "$cover_root")" ]] || [[ -d "$cover_root" && -w "$cover_root" ]]; then
        # The cover is the visible face of the deployment, so it is always
        # rendered: an unsubstituted template is an obvious tell.
        render_cover_site "$cover_root" "${cover_domain:-$reality_domain}" || return 1
    fi
    local cover_names="" cover_name cover_alias=""
    if [[ -n "$cover_domain" ]]; then
        while IFS= read -r cover_name; do
            [[ -n "$cover_name" ]] || continue
            # The alias is a browser convenience, not a second site: it answers
            # with a redirect to the domain, so one canonical cover name serves
            # the page and the certificate carries both.
            if [[ "$cover_name" == "www.$cover_domain" ]]; then
                cover_alias="$cover_name"
                continue
            fi
            cover_names="$cover_names $cover_name"
        done < <(cover_site_names "$cover_domain")
    fi
    local listen_directive
    listen_directive=$(render_nginx_listen_ssl_http2 "127.0.0.1:9443" "proxy_protocol" "$nginx_bin") || return 1

    cat > "$out_file" <<EOF || return 1
# Managed by GoWave Auto NGINX: REALITY Fallback Cover Site
log_format gowave_cover 'cover \$time_iso8601 \$remote_addr \$status';
server {
    $listen_directive
    server_name $reality_domain$cover_names;
    server_tokens off;

    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;

    ssl_protocols TLSv1.3;
    ssl_certificate $live_dir/fullchain.pem;
    ssl_certificate_key $live_dir/privkey.pem;

    root $cover_root;
    index index.html;
    error_page 404 /404.html;

    # Dedicated probe security audit log recording PROXY-restored remote_addr
    access_log $COVER_ACCESS_LOG gowave_cover;
    error_log /dev/null;

    location / {
        try_files \$uri \$uri/ =404;
    }
}
EOF
    if [[ -n "$cover_alias" ]]; then
        cat >> "$out_file" <<EOF || return 1

# The verified alias redirects to the domain. The certificate still names it, and
# a challenge over port 80 is answered by the port-80 vhost, not here.
server {
    $listen_directive
    server_name $cover_alias;
    server_tokens off;

    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;

    ssl_protocols TLSv1.3;
    ssl_certificate $live_dir/fullchain.pem;
    ssl_certificate_key $live_dir/privkey.pem;

    access_log $COVER_ACCESS_LOG gowave_cover;
    error_log /dev/null;

    location / {
        return 301 https://$cover_domain\$request_uri;
    }
}
EOF
    fi
    echo "Generated $out_file."
}

generate_vision_fallback_vhost() {
    local vision_domain="$1"
    local out_file="${2:-/etc/nginx/conf.d/gowave-vision-fallback.conf}"
    local cover_root="${3:-$COVER_REALITY_ROOT}"

    mkdir -p "$(dirname "$out_file")" || return 1
    if [[ "$(id -u)" -eq 0 ]] || [[ -w "/var/www" ]] || [[ -w "$(dirname "$cover_root")" ]] || [[ -d "$cover_root" && -w "$cover_root" ]]; then
        render_cover_site "$cover_root" "$vision_domain" || return 1
    fi

    cat > "$out_file" <<EOF || return 1
# Managed by GoWave Auto NGINX: VLESS TLS Vision Fallback Cover Site
log_format gowave_vision_cover 'cover \$time_iso8601 \$remote_addr \$status';
server {
    listen 127.0.0.1:9444 proxy_protocol;
    server_name $vision_domain;
    server_tokens off;
    access_log /var/log/nginx/gowave-vision-fallback-access.log gowave_vision_cover;
    error_log /dev/null;

    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;

    root $cover_root;
    index index.html;

    location / {
        try_files \$uri \$uri/ =404;
    }
}
EOF
    echo "Generated $out_file."
}

deploy_hook_ownership_record() {
    printf '%s\n' "${1:-/var/lib/gowave-auto-nginx/recovery}/deploy-hook-ownership.json"
}

deploy_hook_record_matches() {
    local record="$1"
    local hook_file="$2"
    local digest="$3"

    if [[ ! -f "$record" || -L "$record" ]]; then
        return 1
    fi
    python3 - "$record" "$hook_file" "$digest" <<'PY'
import json
import sys

record_path, hook_path, digest = sys.argv[1:4]
try:
    with open(record_path, "r", encoding="utf-8") as stream:
        data = json.load(stream)
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if (
    isinstance(data, dict)
    and data.get("created_by_tx") is True
    and data.get("path") == hook_path
    and data.get("sha256") == digest
) else 1)
PY
}

deploy_hook_owned_by_prior_transaction() {
    local hook_file="$1"
    local recovery_root="$2"

    if [[ ! -f "$hook_file" || -L "$hook_file" ]]; then
        return 1
    fi
    if [[ ! -d "$recovery_root" || -L "$recovery_root" ]]; then
        return 1
    fi
    local digest
    digest=$(sha256sum -- "$hook_file" 2>/dev/null | awk '{print $1}' || true)
    if [[ -z "$digest" ]]; then
        return 1
    fi
    # The record outside the transaction directories outlives snapshot purges and
    # deletions, so a repeated install still recognises the hook it installed.
    if deploy_hook_record_matches "$(deploy_hook_ownership_record "$recovery_root")" "$hook_file" "$digest"; then
        return 0
    fi
    local manifest
    for manifest in "${recovery_root}"/*/deploy-hook-manifest.json; do
        if deploy_hook_record_matches "$manifest" "$hook_file" "$digest"; then
            return 0
        fi
    done
    return 1
}

verify_deploy_hook_preflight() {
    local hook_file="${1:-/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh}"
    local transaction_id="${2:-}"
    local recovery_root="${3:-/var/lib/gowave-auto-nginx/recovery}"

    if [[ -e "$hook_file" ]] || [[ -L "$hook_file" ]]; then
        if [[ -n "$transaction_id" ]]; then
            local manifest="${recovery_root}/${transaction_id}/deploy-hook-manifest.json"
            # The manifest records that a transaction created a hook at this path;
            # it does not say that what now sits there is that hook. A symlink, a
            # directory or a FIFO is never adopted on the strength of the manifest
            # alone, and neither is a file whose bytes or path differ from the
            # recorded ones.
            if [[ -f "$manifest" && ! -L "$manifest" && -f "$hook_file" && ! -L "$hook_file" ]]; then
                local owned
                owned=$(python3 -c 'import hashlib,json,sys; m,h=sys.argv[1:3]; d=json.load(open(m,"r",encoding="utf-8")); s=hashlib.sha256(open(h,"rb").read()).hexdigest(); print("1" if d.get("created_by_tx") is True and d.get("path")==h and d.get("sha256")==s else "0")' "$manifest" "$hook_file" 2>/dev/null || echo "0")
                if [[ "$owned" == "1" ]]; then
                    return 0
                fi
            fi
        fi
        # A repeated install finds the hook an earlier transaction installed. It is
        # only recognised as ours when that transaction recorded this exact path and
        # the file still hashes to what was recorded, so a hook written or edited by
        # someone else stays a refusal rather than a file this product overwrites.
        if deploy_hook_owned_by_prior_transaction "$hook_file" "$recovery_root"; then
            return 0
        fi
        echo "Error: Pre-existing unowned Certbot deploy hook found at $hook_file. Refusing to overwrite unmanaged host resource." >&2
        return 1
    fi

    local hook_dir
    hook_dir=$(dirname "$hook_file")
    if [[ -e "$hook_dir" && -L "$hook_dir" ]]; then
        echo "Error: Certbot renewal hook directory $hook_dir is an unsafe symlink." >&2
        return 1
    fi
    return 0
}

install_managed_deploy_hook() {
    local transaction_id="$1"
    local hook_file="${2:-/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh}"
    local recovery_root="${3:-/var/lib/gowave-auto-nginx/recovery}"

    verify_deploy_hook_preflight "$hook_file" "$transaction_id" "$recovery_root" || return 1

    local hook_dir resolved_hook_dir metadata owner mode
    hook_dir=$(dirname "$hook_file") || return 1
    resolved_hook_dir=$(realpath -m -- "$hook_dir") || {
        echo "Error: Could not resolve Certbot deploy-hook directory." >&2
        return 1
    }
    if [[ "$resolved_hook_dir" != "$hook_dir" ]]; then
        echo "Error: Certbot deploy-hook directory contains a symlink or non-normalized path." >&2
        return 1
    fi
    mkdir -p -- "$hook_dir" || {
        echo "Error: Could not create Certbot deploy-hook directory." >&2
        return 1
    }
    if [[ ! -d "$hook_dir" || -L "$hook_dir" ]]; then
        echo "Error: Certbot deploy-hook directory is not a real directory." >&2
        return 1
    fi
    metadata=$(stat -c '%u:%a' -- "$hook_dir") || {
        echo "Error: Could not verify Certbot deploy-hook directory." >&2
        return 1
    }
    owner="${metadata%%:*}"
    if [[ "$owner" != "$(id -u)" ]]; then
        echo "Error: Certbot deploy-hook directory is not owned by the current user." >&2
        return 1
    fi
    chmod 0755 -- "$hook_dir" || {
        echo "Error: Could not enforce Certbot deploy-hook directory permissions." >&2
        return 1
    }
    metadata=$(stat -c '%u:%a' -- "$hook_dir") || return 1
    owner="${metadata%%:*}"
    mode="${metadata#*:}"
    if [[ "$owner" != "$(id -u)" || "$mode" != "755" ]]; then
        echo "Error: Certbot deploy-hook directory owner or mode verification failed." >&2
        return 1
    fi

    local snap_dir="${recovery_root}/${transaction_id}" resolved_snap_dir
    resolved_snap_dir=$(realpath -m -- "$snap_dir") || {
        echo "Error: Could not resolve deploy-hook recovery directory." >&2
        return 1
    }
    if [[ "$snap_dir" != /* || "$snap_dir" == "/" || "$resolved_snap_dir" != "$snap_dir" ]]; then
        echo "Error: Deploy-hook recovery path is not a normalized absolute path without symlinks." >&2
        return 1
    fi
    mkdir -p -- "$snap_dir" || {
        echo "Error: Could not create deploy-hook recovery directory." >&2
        return 1
    }
    if [[ ! -d "$snap_dir" || -L "$snap_dir" ]]; then
        echo "Error: Deploy-hook recovery path is not a real directory." >&2
        return 1
    fi
    metadata=$(stat -c '%u:%a' -- "$snap_dir") || {
        echo "Error: Could not verify deploy-hook recovery directory." >&2
        return 1
    }
    owner="${metadata%%:*}"
    if [[ "$owner" != "$(id -u)" ]]; then
        echo "Error: Deploy-hook recovery directory is not owned by the current user." >&2
        return 1
    fi
    chmod 0700 -- "$snap_dir" || {
        echo "Error: Could not secure deploy-hook recovery directory." >&2
        return 1
    }
    metadata=$(stat -c '%u:%a' -- "$snap_dir") || return 1
    owner="${metadata%%:*}"
    mode="${metadata#*:}"
    if [[ "$owner" != "$(id -u)" || "$mode" != "700" ]]; then
        echo "Error: Deploy-hook recovery directory owner or mode verification failed." >&2
        return 1
    fi

    # A hard kill between writing the hook and publishing it must not leave an
    # executable sibling in the hooks directory: certbot runs every executable
    # file here at each renewal. The sibling is therefore written non-executable
    # and only the published path is made executable, and a leftover from an
    # earlier crash is swept before this run adds its own.
    local leftover
    for leftover in "${hook_file}.tmp."*; do
        [[ -e "$leftover" || -L "$leftover" ]] || continue
        rm -f -- "$leftover" || true
    done
    local manifest="${snap_dir}/deploy-hook-manifest.json"
    local tmp_file="${hook_file}.tmp.$$"
    if ! cat > "$tmp_file" <<'EOF'
#!/bin/sh
# Managed by GoWave Auto NGINX: Automated ACME Reload Hook
if nginx -t -q; then
    systemctl reload nginx
fi
EOF
    then
        echo "Error: Could not write temporary Certbot deploy hook." >&2
        return 1
    fi
    if ! chmod 0600 -- "$tmp_file" || ! sync "$tmp_file"; then
        rm -f -- "$tmp_file" || true
        echo "Error: Could not secure and sync temporary Certbot deploy hook." >&2
        return 1
    fi

    local digest
    digest=$(sha256sum "$tmp_file" | awk '{print $1}') || {
        rm -f -- "$tmp_file" || true
        echo "Error: Could not calculate Certbot deploy-hook digest." >&2
        return 1
    }
    python3 -c 'import json, os, sys; manifest_path, tx_id, path, digest = sys.argv[1:5]; flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0); fd = os.open(manifest_path, flags, 0o600); stream = os.fdopen(fd, "w", encoding="utf-8"); json.dump({"transaction_id": tx_id, "path": path, "created_by_tx": True, "sha256": digest}, stream, indent=2); stream.flush(); os.fsync(stream.fileno()); stream.close()' "$manifest" "$transaction_id" "$hook_file" "$digest" || {
        rm -f -- "$tmp_file" || true
        echo "Error: Could not create deploy-hook ownership manifest safely." >&2
        return 1
    }
    if ! chmod 0600 -- "$manifest"; then
        rm -f -- "$tmp_file" || true
        echo "Error: Could not enforce private deploy-hook manifest permissions." >&2
        return 1
    fi
    metadata=$(stat -c '%u:%a' -- "$manifest") || {
        rm -f -- "$tmp_file" || true
        echo "Error: Could not verify deploy-hook ownership manifest." >&2
        return 1
    }
    owner="${metadata%%:*}"
    mode="${metadata#*:}"
    if [[ "$owner" != "$(id -u)" || "$mode" != "600" ]]; then
        rm -f -- "$tmp_file" || true
        echo "Error: Deploy-hook manifest owner or mode verification failed." >&2
        return 1
    fi
    sync "$manifest" && sync "$snap_dir" || {
        rm -f -- "$tmp_file" || true
        echo "Error: Could not sync deploy-hook ownership manifest." >&2
        return 1
    }

    mv -f -- "$tmp_file" "$hook_file" || {
        rm -f -- "$tmp_file" || true
        echo "Error: Could not install managed Certbot deploy hook." >&2
        return 1
    }
    # Executable only now, at the name certbot is meant to run: between the write
    # and the rename the bytes were never executable, so a kill leaves a sibling
    # certbot skips (and the next run sweeps).
    if ! chmod 0755 -- "$hook_file"; then
        echo "Error: Could not make the managed Certbot deploy hook executable." >&2
        return 1
    fi
    sync "$hook_dir" || {
        echo "Error: Could not sync Certbot deploy-hook directory after installation." >&2
        return 1
    }
    local ownership_record ownership_tmp
    ownership_record=$(deploy_hook_ownership_record "$recovery_root")
    ownership_tmp="${ownership_record}.tmp.$$"
    python3 -c 'import json, os, sys; record, tx_id, path, digest = sys.argv[1:5]; flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0); fd = os.open(record, flags, 0o600); stream = os.fdopen(fd, "w", encoding="utf-8"); json.dump({"transaction_id": tx_id, "path": path, "created_by_tx": True, "sha256": digest}, stream, indent=2); stream.flush(); os.fsync(stream.fileno()); stream.close()' "$ownership_tmp" "$transaction_id" "$hook_file" "$digest" || {
        rm -f -- "$ownership_tmp" || true
        echo "Error: Could not record deploy-hook ownership for later transactions." >&2
        return 1
    }
    if ! chmod 0600 -- "$ownership_tmp" || ! sync "$ownership_tmp" ||
        ! mv -f -- "$ownership_tmp" "$ownership_record" || ! sync "$recovery_root"; then
        rm -f -- "$ownership_tmp" || true
        echo "Error: Could not publish the deploy-hook ownership record." >&2
        return 1
    fi
    echo "Configured managed ACME renewal hook in $hook_file."
}
rollback_managed_deploy_hook() {
    local transaction_id="$1"
    local hook_file="${2:-/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh}"
    local recovery_root="${3:-/var/lib/gowave-auto-nginx/recovery}"

    local manifest="${recovery_root}/${transaction_id}/deploy-hook-manifest.json"
    if [[ ! -e "$manifest" && ! -L "$manifest" ]]; then
        if [[ -e "$hook_file" || -L "$hook_file" ]]; then
            # A repeated install finds the hook an earlier transaction installed
            # and this transaction never touched. The ownership records name that
            # earlier transaction, so a hook that still hashes to what they
            # recorded is provably the product's own and there is nothing here to
            # undo: refusing would report an incomplete rollback, and demand
            # manual recovery, for a failure that left no side effect behind.
            if python3 - "$hook_file" "$recovery_root" <<'PY'
import hashlib, json, os, sys
hook, root = sys.argv[1], sys.argv[2]
try:
    with open(hook, "rb") as stream:
        digest = hashlib.sha256(stream.read()).hexdigest()
except OSError:
    sys.exit(1)
records = [os.path.join(root, "deploy-hook-ownership.json")]
try:
    records += [os.path.join(root, name, "deploy-hook-manifest.json")
                for name in sorted(os.listdir(root))]
except OSError:
    pass
for record in records:
    try:
        with open(record, encoding="utf-8") as stream:
            data = json.load(stream)
    except Exception:
        continue
    if not isinstance(data, dict) or data.get("created_by_tx") is not True:
        continue
    if data.get("path") == hook and data.get("sha256") == digest:
        sys.exit(0)
sys.exit(1)
PY
            then
                return 0
            fi
            echo "Error: Deploy hook exists without an ownership manifest; refusing to claim rollback succeeded." >&2
            return 1
        fi
        return 0
    fi
    if [[ ! -f "$manifest" || -L "$manifest" ]]; then
        echo "Error: Deploy-hook rollback manifest is missing, non-regular, or a symlink." >&2
        return 1
    fi

    local manifest_data
    manifest_data=$(python3 - "$manifest" "$transaction_id" "$hook_file" <<'PY'
import json
import re
import sys

path, expected_tx, expected_hook = sys.argv[1:4]
try:
    with open(path, "r", encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict):
        raise ValueError("manifest root must be an object")
    if data.get("transaction_id") != expected_tx or data.get("path") != expected_hook:
        raise ValueError("manifest transaction/path mismatch")
    created = data.get("created_by_tx")
    if type(created) is not bool:
        raise ValueError("created_by_tx must be a boolean")
    digest = data.get("sha256", "")
    if not isinstance(digest, str):
        raise ValueError("sha256 must be a string")
    if created and not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("created hook digest is invalid")
    print("1" if created else "0")
    print(digest)
except Exception as exc:
    print(f"Invalid deploy-hook rollback manifest: {type(exc).__name__}", file=sys.stderr)
    sys.exit(1)
PY
    ) || {
        echo "Error: Refusing deploy-hook rollback because its ownership manifest is invalid." >&2
        return 1
    }

    local -a manifest_fields=()
    mapfile -t manifest_fields <<< "$manifest_data"
    if [[ "${#manifest_fields[@]}" -ne 2 ]]; then
        echo "Error: Deploy-hook rollback manifest has an invalid field count." >&2
        return 1
    fi
    local created_by_tx="${manifest_fields[0]}"
    local recorded_sha="${manifest_fields[1]}"
    if [[ "$created_by_tx" != "1" ]]; then
        return 0
    fi

    if [[ ! -e "$hook_file" && ! -L "$hook_file" ]]; then
        return 0
    fi
    if [[ -L "$hook_file" ]]; then
        echo "Warning: Deploy hook $hook_file is now a symlink; preserving modified object and reporting incomplete recovery." >&2
        return 1
    fi
    if [[ ! -f "$hook_file" ]]; then
        echo "Warning: Deploy hook $hook_file is not a regular file; preserving modified object and reporting incomplete recovery." >&2
        return 1
    fi

    local current_sha
    current_sha=$(sha256sum "$hook_file" | awk '{print $1}') || {
        echo "Error: Could not verify managed deploy-hook digest." >&2
        return 1
    }
    if [[ "$current_sha" != "$recorded_sha" ]]; then
        echo "Warning: Deploy hook $hook_file was modified after installation (digest mismatch); preserving modified object and reporting incomplete recovery." >&2
        return 1
    fi

    rm -f "$hook_file" || {
        echo "Error: Could not remove transaction-owned deploy hook $hook_file." >&2
        return 1
    }
    sync "$(dirname "$hook_file")" || {
        echo "Error: Could not sync deploy-hook directory after rollback." >&2
        return 1
    }
    rm -f -- "$(deploy_hook_ownership_record "$recovery_root")" || {
        echo "Error: Could not clear the deploy-hook ownership record after rollback." >&2
        return 1
    }
    return 0
}

configure_certbot_deploy_hook() {
    local tx_id="${1:-panel_install}"
    local hook_dir="/etc/letsencrypt/renewal-hooks/deploy"
    local hook_file="$hook_dir/gowave-nginx.sh"

    install_managed_deploy_hook "$tx_id" "$hook_file"
}

# The local ACME fixture is a test-only trust anchor. Its endpoint is pinned so
# enabling test mode never turns GOWAVE_ACME_SERVER into an arbitrary-URL option.
GOWAVE_ACME_TEST_ENDPOINT="https://pebble.testbed.internal:14000/dir"
GOWAVE_ACME_STAGING_ENDPOINT="https://acme-staging-v02.api.letsencrypt.org/directory"

acme_test_mode_enabled() {
    [[ "${GOWAVE_ACME_TEST_MODE:-0}" == "1" ]]
}

validate_acme_test_ca() {
    local ca_file="${GOWAVE_ACME_TEST_CA_FILE:-}"
    local expected_sha256="${GOWAVE_ACME_TEST_CA_SHA256:-}"
    if [[ -z "$ca_file" || -z "$expected_sha256" ]]; then
        echo "Error: test-only ACME mode requires GOWAVE_ACME_TEST_CA_FILE and GOWAVE_ACME_TEST_CA_SHA256." >&2
        return 1
    fi
    if [[ -L "$ca_file" || ! -f "$ca_file" ]]; then
        echo "Error: GOWAVE_ACME_TEST_CA_FILE must be a regular file, not a symlink." >&2
        return 1
    fi
    if [[ ! "$expected_sha256" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "Error: GOWAVE_ACME_TEST_CA_SHA256 must be a 64-character hex digest." >&2
        return 1
    fi
    local actual_sha256
    actual_sha256=$(sha256sum -- "$ca_file" 2>/dev/null | awk '{print $1}')
    if [[ "$actual_sha256" != "$expected_sha256" ]]; then
        echo "Error: ACME test CA digest mismatch; refusing an unpinned trust anchor." >&2
        return 1
    fi
    return 0
}

run_certbot() {
    if acme_test_mode_enabled && [[ "${GOWAVE_ACME_SERVER:-}" == "$GOWAVE_ACME_TEST_ENDPOINT" ]]; then
        REQUESTS_CA_BUNDLE="$GOWAVE_ACME_TEST_CA_FILE" \
            SSL_CERT_FILE="$GOWAVE_ACME_TEST_CA_FILE" \
            certbot "$@"
        return
    fi
    certbot "$@"
}

# verify_renewal_dry_run LINEAGE
# The issuance that just succeeded says nothing about renewal: the port-80
# webroot vhost, the authenticator recorded in `renewal/<lineage>.conf` and the
# deploy hook all take part only when a renewal runs. A dry run revalidates one
# named lineage through that recorded path while NGINX serves, and it stores no
# certificate, so it changes nothing a host already has — including lineages
# this product does not own. Endpoint selection stays isolated from issuance
# arguments: public ACME dry runs always target Let's Encrypt staging, while
# validated local fixture mode uses the pinned Pebble endpoint and CA trust.
verify_renewal_dry_run() {
    local lineage="${1:?a lineage name is required}"
    if (( $# != 1 )); then
        echo "Error: verify_renewal_dry_run accepts only a lineage name." >&2
        return 1
    fi
    validate_acme_server "${GOWAVE_ACME_SERVER:-}" || return 1
    local dry_run_server="$GOWAVE_ACME_STAGING_ENDPOINT"
    if acme_test_mode_enabled && [[ "${GOWAVE_ACME_SERVER:-}" == "$GOWAVE_ACME_TEST_ENDPOINT" ]]; then
        dry_run_server="$GOWAVE_ACME_TEST_ENDPOINT"
    fi
    echo "Verifying renewal of the $lineage lineage with a dry run..."
    run_certbot renew --dry-run --cert-name "$lineage" --non-interactive \
        --no-random-sleep-on-renew --server "$dry_run_server"
}

validate_acme_server() {
    local server="${1:-}"
    if [[ -z "$server" ]]; then
        return 0
    fi
    if [[ "$server" == "$GOWAVE_ACME_TEST_ENDPOINT" ]]; then
        if ! acme_test_mode_enabled; then
            echo "Error: Invalid GOWAVE_ACME_SERVER: the local ACME fixture endpoint is accepted only with GOWAVE_ACME_TEST_MODE=1." >&2
            return 1
        fi
        validate_acme_test_ca || return 1
        return 0
    fi
    if [[ "$server" != "https://acme-staging-v02.api.letsencrypt.org/directory" && \
          "$server" != "https://acme-v02.api.letsencrypt.org/directory" ]]; then
        if acme_test_mode_enabled; then
            echo "Error: test-only ACME mode accepts only the pinned fixture endpoint '$GOWAVE_ACME_TEST_ENDPOINT' or a Let's Encrypt Staging/Production directory; refusing '$server'." >&2
        else
            echo "Error: Invalid GOWAVE_ACME_SERVER: '$server'. Only 'https://acme-staging-v02.api.letsencrypt.org/directory' or 'https://acme-v02.api.letsencrypt.org/directory' are supported." >&2
        fi
        return 1
    fi
    return 0
}

# renewal_directory CONF - print the ACME directory a renewal config was issued
# against. An empty result means the file carries no readable `server` field, and
# the caller has to fail closed: guessing the directory is what mixes staging and
# production into one lineage.
renewal_directory() {
    local conf="$1"
    local server=""
    local key val
    [[ -f "$conf" ]] || return 1
    while IFS='=' read -r key val || [[ -n "$key" ]]; do
        key=$(echo "$key" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
        if [[ "$key" == "server" ]]; then
            server=$(echo "$val" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
            break
        fi
    done < "$conf"
    printf '%s' "$server"
}

check_acme_lineage() {
    local domain="$1"
    local target_server="${2:-https://acme-v02.api.letsencrypt.org/directory}"
    local renewal_conf="${3:-/etc/letsencrypt/renewal/${domain}.conf}"
    local live_dir="${4:-/etc/letsencrypt/live/${domain}}"
    local fixture_target=0

    if [[ "$target_server" == "$GOWAVE_ACME_TEST_ENDPOINT" ]]; then
        if ! acme_test_mode_enabled; then
            echo "Error: ACME lineage for $domain targets the local fixture endpoint without GOWAVE_ACME_TEST_MODE=1." >&2
            return 1
        fi
        validate_acme_test_ca || return 1
        fixture_target=1
    fi

    if [[ -f "$renewal_conf" ]]; then
        local existing_server=""
        existing_server=$(renewal_directory "$renewal_conf")

        if [[ -z "$existing_server" ]]; then
            echo "Error: Existing renewal lineage for $domain has no readable 'server' field in $renewal_conf; failing closed to prevent cross-lineage staging/production reuse." >&2
            return 1
        fi

        local recognized=0
        if [[ "$existing_server" == "https://acme-staging-v02.api.letsencrypt.org/directory" || \
              "$existing_server" == "https://acme-v02.api.letsencrypt.org/directory" ]]; then
            recognized=1
        elif [[ "$existing_server" == "$GOWAVE_ACME_TEST_ENDPOINT" ]] && acme_test_mode_enabled; then
            validate_acme_test_ca || return 1
            recognized=1
        fi
        if [[ "$recognized" -ne 1 ]]; then
            echo "Error: Existing renewal lineage for $domain uses unrecognized ACME directory: '$existing_server'." >&2
            return 1
        fi

        if [[ "$existing_server" != "$target_server" ]]; then
            echo "Error: ACME directory mismatch for $domain: existing lineage in $renewal_conf was issued by '$existing_server', but requested server is '$target_server'. Staging and production lineages cannot be mixed." >&2
            return 1
        fi
    fi

    local fullchain="$live_dir/fullchain.pem"
    if [[ -s "$fullchain" ]]; then
        if [[ "$fixture_target" -eq 1 ]]; then
            if ! openssl verify -CAfile "$GOWAVE_ACME_TEST_CA_FILE" -untrusted "$fullchain" "$fullchain" >/dev/null 2>&1; then
                echo "Error: Existing certificate for $domain does not chain to the pinned local ACME test CA; refusing to reuse a cross-lineage certificate." >&2
                return 1
            fi
        else
            local issuer
            issuer=$(openssl x509 -in "$fullchain" -noout -issuer 2>/dev/null || true)
            local is_staging_cert=0
            if [[ "$issuer" =~ \(STAGING\) ]]; then
                is_staging_cert=1
            fi
            if [[ "$target_server" == "https://acme-staging-v02.api.letsencrypt.org/directory" && "$is_staging_cert" -eq 0 ]]; then
                echo "Error: Existing certificate for $domain was issued by production ($issuer), but requested ACME server is staging ($target_server)." >&2
                return 1
            elif [[ "$target_server" == "https://acme-v02.api.letsencrypt.org/directory" && "$is_staging_cert" -eq 1 ]]; then
                echo "Error: Existing certificate for $domain was issued by staging ($issuer), but requested ACME server is production ($target_server)." >&2
                return 1
            fi
        fi
    fi

    return 0
}

# select_acme_lineage NAME TARGET_SERVER [LETSENCRYPT_ROOT]
#
# Print the live directory of a lineage that already covers NAME, or nothing when
# the name has to be issued a lineage of its own. Adoption is what keeps a repeat
# install from growing a second lineage beside the one the host already serves:
# certbot names a lineage after `--cert-name`, and a host whose certificate name
# carries a suffix (`example.com-0001`) would otherwise be issued `example.com`
# and end up with two.
#
# A lineage qualifies only when all three hold, because each one is a way to serve
# the wrong certificate:
#   * its renewal config names TARGET_SERVER (the existing isolation, unchanged);
#   * its certificate has not expired;
#   * its certificate covers NAME.
# Order is deterministic — the exact-name lineage first, then the rest by
# directory name ascending — so the same tree always yields the same answer.
select_acme_lineage() {
    local name="$1"
    local target_server="${2:-https://acme-v02.api.letsencrypt.org/directory}"
    local letsencrypt_root="${3:-/etc/letsencrypt}"
    local live_root="${letsencrypt_root}/live"
    local renewal_root="${letsencrypt_root}/renewal"

    # An empty or unreadable tree is not an error: it is a host that has to be
    # issued its first lineage.
    [[ -d "$live_root" ]] || return 0

    local -a order=()
    local entry candidate
    if [[ -d "${live_root}/${name}" && ! -L "${live_root}/${name}" ]]; then
        order+=("$name")
    fi
    # `-type d` already excludes a symlinked entry: it reports the link, not its
    # target, and a lineage directory certbot created is never a symlink.
    while IFS= read -r entry; do
        candidate=$(basename -- "$entry")
        [[ "$candidate" == "$name" ]] && continue
        order+=("$candidate")
    done < <(find "$live_root" -mindepth 1 -maxdepth 1 -type d -print 2>/dev/null | LC_ALL=C sort)

    if (( ${#order[@]} == 0 )); then
        return 0
    fi

    for candidate in "${order[@]}"; do
        local live_dir="${live_root}/${candidate}"
        local fullchain="${live_dir}/fullchain.pem"
        local renewal_conf="${renewal_root}/${candidate}.conf"
        [[ -s "$fullchain" && -f "$renewal_conf" ]] || continue

        local issued_by
        issued_by=$(renewal_directory "$renewal_conf")
        if [[ "$issued_by" != "$target_server" ]]; then
            echo "Not adopting the ACME lineage $candidate for $name: it was not issued by $target_server." >&2
            continue
        fi
        if ! openssl x509 -checkend 0 -noout -in "$fullchain" >/dev/null 2>&1; then
            echo "Not adopting the ACME lineage $candidate for $name: its certificate has expired." >&2
            continue
        fi
        # OpenSSL builds differ in whether a mismatch reaches the exit status, so
        # the explicit result text is inspected as well, exactly as
        # verify_acme_certificate does.
        local host_check
        if ! host_check=$(openssl x509 -checkhost "$name" -noout -in "$fullchain" 2>&1); then
            continue
        fi
        if [[ "$host_check" != "Hostname $name does match certificate" ]]; then
            continue
        fi

        printf '%s\n' "$live_dir"
        echo "Adopting the ACME lineage $candidate for $name: it covers the name and matches the ACME directory." >&2
        return 0
    done
    return 0
}

# record_certificate_lineages STATE_FILE PANEL_LIVE_DIR REALITY_LIVE_DIR [VISION_LIVE_DIR]
#
# Record the directories the vhosts and the Vision inbound reference, so an
# operator reading state.json sees which lineage serves which name and a later
# re-render does not have to re-derive it. The file is written before issuance:
# a run that dies mid-issuance still leaves the choice it made.
record_certificate_lineages() {
    local state_file="$1"
    local panel_dir="$2"
    local reality_dir="$3"
    local vision_dir="${4:-}"

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$state_file" "$panel_dir" "$reality_dir" "$vision_dir" <<'PY'
import json
import os
import sys

from modules.api_client import atomic_write_state

state_path, panel_dir, reality_dir, vision_dir = sys.argv[1:5]
state = {}
if os.path.exists(state_path):
    with open(state_path, encoding="utf-8") as handle:
        state = json.load(handle)
if not isinstance(state, dict):
    raise SystemExit("state.json is not an object; refusing to record certificate lineages.")
lineages = {"panel": panel_dir, "reality": reality_dir}
if vision_dir:
    lineages["vision"] = vision_dir
state["certificateLineages"] = lineages
atomic_write_state(state, state_path)
PY
    echo "Recorded the selected certificate lineages in $state_file."
}

# record_domain_ownership STATE_FILE ROLE PANEL_NAME REALITY_NAME VISION_NAME COVER_NAME COVER_WWW
#
# Records which owned name serves which role and which certificate carries it,
# so a migration or resume reads the selection instead of re-deriving a domain
# from a transport name. Nothing here is a secret: names and the alias choice
# are exactly what the operator already sees on the review screen.
record_domain_ownership() {
    local state_file="$1"
    local role="$2"
    local panel_name="$3"
    local reality_name="$4"
    local vision_name="${5:-}"
    local cover_name="${6:-}"
    local cover_www="${7:-no}"

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$state_file" "$role" "$panel_name" "$reality_name" "$vision_name" \
        "$cover_name" "$cover_www" <<'PY'
import json
import os
import sys

from modules.api_client import atomic_write_state

(state_path, role, panel_name, reality_name,
 vision_name, cover_name, cover_www) = sys.argv[1:8]
state = {}
if os.path.exists(state_path):
    with open(state_path, encoding="utf-8") as handle:
        state = json.load(handle)
if not isinstance(state, dict):
    raise SystemExit("state.json is not an object; refusing to record domain ownership.")
if role not in {"panel", "node"}:
    raise SystemExit("domain ownership records a panel or a node role.")
cover_alias = "www." + cover_name if cover_name and cover_www == "yes" else ""
names = {"panel": panel_name, "reality": reality_name}
if vision_name:
    names["vision"] = vision_name
if cover_name:
    names["cover"] = cover_name
if cover_alias:
    names["coverAlias"] = cover_alias
sans = {"panel": [panel_name], "reality": [reality_name]}
if cover_name:
    sans["reality"] += [name for name in (cover_name, cover_alias) if name]
if vision_name:
    sans["vision"] = [vision_name]
state["domainOwnership"] = {"role": role, "names": names, "sans": sans}
atomic_write_state(state, state_path)
PY
    echo "Recorded domain ownership for $role in $state_file."
}

# The domain names this host recorded when it was installed, one TAB-separated
# line: panel, reality, vision, cover domain, cover alias choice. A domain change
# repoints the Panel and REALITY names only; the cover domain stays the name that
# was recorded, because it may be the only owned name the deployment has. Prints
# nothing when no ownership was ever recorded or the file is unreadable.
recorded_domain_names() {
    local state_file="$1"
    [[ -f "$state_file" ]] || return 0
    python3 - "$state_file" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        state = json.load(handle)
except (OSError, ValueError):
    raise SystemExit(0)
if not isinstance(state, dict):
    raise SystemExit(0)
ownership = state.get("domainOwnership")
if not isinstance(ownership, dict):
    raise SystemExit(0)
names = ownership.get("names")
if not isinstance(names, dict):
    raise SystemExit(0)
cover = names.get("cover") if isinstance(names.get("cover"), str) else ""
alias = "yes" if cover and names.get("coverAlias") else "no"
print("\t".join([
    names.get("panel") or "",
    names.get("reality") or "",
    names.get("vision") or "",
    cover,
    alias,
]))
PY
}

snapshot_acme_lineage() {
    local transaction_id="$1"
    local domain="$2"
    local recovery_root="${3:-/var/lib/gowave-auto-nginx/recovery}"
    local letsencrypt_root="${4:-/etc/letsencrypt}"

    if [[ ! "$transaction_id" =~ ^[A-Za-z0-9._-]+$ || ! "$domain" =~ ^[A-Za-z0-9.-]+$ ]]; then
        echo "Error: Invalid transaction ID or domain for ACME snapshot." >&2
        return 1
    fi

    local snap_dir="${recovery_root}/${transaction_id}/acme/${domain}"
    mkdir -p "$snap_dir" || { echo "Error: Could not create ACME snapshot directory for $domain." >&2; return 1; }
    if [[ -L "$snap_dir" ]]; then
        echo "Error: ACME snapshot directory is an unsafe symlink for $domain." >&2
        return 1
    fi
    chmod 0700 "$snap_dir" 2>/dev/null || { echo "Error: Could not secure ACME snapshot directory for $domain." >&2; return 1; }

    local renewal_conf="${letsencrypt_root}/renewal/${domain}.conf"
    local live_dir="${letsencrypt_root}/live/${domain}"
    local archive_dir="${letsencrypt_root}/archive/${domain}"
    local meta_file="${snap_dir}/lineage-manifest.json"
    local existed_before=false cert_serial="" cert_fingerprint=""

    if [[ -e "$renewal_conf" || -L "$renewal_conf" || -e "$live_dir" || -L "$live_dir" ]]; then
        if [[ ! -f "$renewal_conf" || -L "$renewal_conf" || ! -d "$live_dir" || -L "$live_dir" ]]; then
            echo "Error: Existing ACME lineage for $domain is incomplete or unsafe; refusing to snapshot it." >&2
            return 1
        fi
        mkdir -p "$snap_dir/archive" "$snap_dir/live" || { echo "Error: Could not create ACME snapshot subdirectories for $domain." >&2; return 1; }
        chmod 0700 "$snap_dir/archive" "$snap_dir/live" 2>/dev/null || { echo "Error: Could not secure ACME snapshot subdirectories for $domain." >&2; return 1; }
        cp -p "$renewal_conf" "$snap_dir/renewal.conf" || { echo "Error: Could not snapshot ACME renewal config for $domain." >&2; return 1; }

        local archive_real
        archive_real=$(realpath -e -- "$archive_dir") || { echo "Error: ACME archive directory is missing for existing lineage $domain." >&2; return 1; }
        local f link_path target real_file bn
        for f in cert.pem chain.pem fullchain.pem privkey.pem; do
            link_path="${live_dir}/${f}"
            if [[ -L "$link_path" ]]; then
                target=$(readlink "$link_path") || { echo "Error: Could not read ACME symlink $f for $domain." >&2; return 1; }
                if [[ -z "$target" || "$target" == /* ]]; then
                    echo "Error: Unsafe ACME symlink target for $domain/$f." >&2
                    return 1
                fi
                printf '%s\n' "$target" > "$snap_dir/live/${f}.target" || { echo "Error: Could not snapshot ACME symlink target for $domain/$f." >&2; return 1; }
                chmod 0600 "$snap_dir/live/${f}.target" 2>/dev/null || { echo "Error: Could not secure ACME symlink metadata for $domain/$f." >&2; return 1; }
                real_file=$(realpath -e -- "$link_path") || { echo "Error: ACME symlink $domain/$f is broken." >&2; return 1; }
                case "$real_file" in
                    "$archive_real"/*) ;;
                    *)
                        echo "Error: ACME symlink $domain/$f escapes its archive directory." >&2
                        return 1
                        ;;
                esac
                bn=$(basename "$real_file")
                cp -p "$real_file" "$snap_dir/archive/$bn" || { echo "Error: Could not snapshot ACME archive file $bn for $domain." >&2; return 1; }
                if [[ "$bn" =~ ^privkey ]]; then
                    chmod 0600 "$snap_dir/archive/$bn" 2>/dev/null || { echo "Error: Could not secure snapshotted ACME private key for $domain." >&2; return 1; }
                else
                    chmod 0644 "$snap_dir/archive/$bn" 2>/dev/null || { echo "Error: Could not set snapshotted ACME certificate permissions for $domain." >&2; return 1; }
                fi
            elif [[ -f "$link_path" ]]; then
                cp -p "$link_path" "$snap_dir/live/$f" || { echo "Error: Could not snapshot ACME live file $f for $domain." >&2; return 1; }
                if [[ "$f" == "privkey.pem" ]]; then
                    chmod 0600 "$snap_dir/live/$f" 2>/dev/null || { echo "Error: Could not secure snapshotted ACME private key for $domain." >&2; return 1; }
                fi
            else
                if [[ "$f" == "fullchain.pem" || "$f" == "privkey.pem" ]]; then
                    echo "Error: Existing ACME lineage is missing required file $domain/$f." >&2
                    return 1
                fi
                continue
            fi
        done

        local fullchain="${live_dir}/fullchain.pem" privkey="${live_dir}/privkey.pem"
        openssl x509 -in "$fullchain" -noout >/dev/null 2>&1 || { echo "Error: Existing ACME certificate is invalid for $domain." >&2; return 1; }
        local pub_from_cert pub_from_key
        pub_from_cert=$(openssl x509 -in "$fullchain" -noout -pubkey 2>/dev/null) || { echo "Error: Could not read existing ACME certificate key for $domain." >&2; return 1; }
        pub_from_key=$(openssl pkey -in "$privkey" -pubout 2>/dev/null) || { echo "Error: Could not read existing ACME private key for $domain." >&2; return 1; }
        if [[ -z "$pub_from_cert" || "$pub_from_cert" != "$pub_from_key" ]]; then
            echo "Error: Existing ACME certificate and private key do not match for $domain." >&2
            return 1
        fi
        cert_serial=$(openssl x509 -in "$fullchain" -noout -serial 2>/dev/null) || { echo "Error: Could not read existing ACME certificate serial for $domain." >&2; return 1; }
        cert_fingerprint=$(openssl x509 -in "$fullchain" -noout -fingerprint -sha256 2>/dev/null) || { echo "Error: Could not read existing ACME certificate fingerprint for $domain." >&2; return 1; }
        if [[ -z "$cert_serial" || -z "$cert_fingerprint" ]]; then
            echo "Error: Existing ACME certificate identity metadata is empty for $domain." >&2
            return 1
        fi
        existed_before=true
    fi

    python3 - "$meta_file" "$domain" "$existed_before" "$cert_serial" "$cert_fingerprint" <<'PY'
import json
import os
import sys

meta_file, domain, existed, serial, fingerprint = sys.argv[1:6]
data = {
    "domain": domain,
    "existed_before": existed == "true",
    "serial": serial,
    "fingerprint": fingerprint,
}
tmp_path = meta_file + ".tmp"
fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(data, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp_path, meta_file)
    dir_fd = os.open(os.path.dirname(meta_file), os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception as exc:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    print(f"Failed to persist ACME snapshot manifest: {type(exc).__name__}", file=sys.stderr)
    raise SystemExit(1)
PY
}

restore_acme_lineage() {
    local transaction_id="$1"
    local domain="$2"
    local recovery_root="${3:-/var/lib/gowave-auto-nginx/recovery}"
    local letsencrypt_root="${4:-/etc/letsencrypt}"

    local snap_dir="${recovery_root}/${transaction_id}/acme/${domain}"
    local meta_file="${snap_dir}/lineage-manifest.json"

    if [[ ! -f "$meta_file" ]]; then
        echo "Error: ACME lineage manifest not found for $domain in $snap_dir" >&2
        return 1
    fi

    local existed
    existed=$(python3 - "$meta_file" "$domain" <<'PY'
import json, sys
path, domain = sys.argv[1:3]
with open(path, encoding="utf-8") as stream:
    data = json.load(stream)
if not isinstance(data, dict) or data.get("domain") != domain or type(data.get("existed_before")) is not bool:
    raise SystemExit(1)
print("1" if data["existed_before"] else "0")
PY
) || { echo "Error: Invalid ACME lineage manifest for $domain" >&2; return 1; }
if [[ "$existed" != "0" && "$existed" != "1" ]]; then
    echo "Error: Invalid existed_before marker for $domain" >&2
    return 1
fi

    local renewal_conf="${letsencrypt_root}/renewal/${domain}.conf"
    local live_dir="${letsencrypt_root}/live/${domain}"
    local archive_dir="${letsencrypt_root}/archive/${domain}"

    if [[ "$existed" == "0" ]]; then
        echo "Removing transaction-created ACME lineage for $domain..." >&2
        rm -f "$renewal_conf" || { echo "Error: Could not remove transaction-created renewal config for $domain" >&2; return 1; }
        rm -rf "$live_dir" "$archive_dir" || { echo "Error: Could not remove transaction-created lineage for $domain" >&2; return 1; }
        return 0
    fi

    echo "Restoring pre-existing ACME lineage for $domain from snapshot..." >&2
    mkdir -p "${letsencrypt_root}/renewal" "$live_dir" "$archive_dir" || { echo "Error: Could not create ACME restore directories for $domain" >&2; return 1; }
    chmod 0755 "${letsencrypt_root}/renewal" "$live_dir" "$archive_dir" 2>/dev/null || { echo "Error: Could not set ACME directory permissions for $domain" >&2; return 1; }

    if [[ -f "$snap_dir/renewal.conf" ]]; then
        cp -p "$snap_dir/renewal.conf" "$renewal_conf" || { echo "Error: Could not restore renewal config for $domain" >&2; return 1; }
        chmod 0644 "$renewal_conf" 2>/dev/null || { echo "Error: Could not set renewal config permissions for $domain" >&2; return 1; }
    fi

    if [[ -d "$snap_dir/archive" ]]; then
        local arc
        for arc in "$snap_dir/archive"/*; do
            [[ -f "$arc" ]] || continue
            local bn
            bn=$(basename "$arc")
            cp -p "$arc" "$archive_dir/$bn" || { echo "Error: Could not restore ACME archive file $bn for $domain" >&2; return 1; }
            if [[ "$bn" =~ ^privkey ]]; then
                chmod 0600 "$archive_dir/$bn" 2>/dev/null || { echo "Error: Could not secure restored private key $bn for $domain" >&2; return 1; }
            else
                chmod 0644 "$archive_dir/$bn" 2>/dev/null || { echo "Error: Could not set restored certificate permissions for $bn ($domain)" >&2; return 1; }
            fi
        done
    fi

    if [[ -d "$snap_dir/live" ]]; then
        local f
        for f in cert.pem chain.pem fullchain.pem privkey.pem; do
            if [[ -f "$snap_dir/live/${f}.target" ]]; then
                local tgt
                tgt=$(cat "$snap_dir/live/${f}.target") || { echo "Error: Could not read ACME symlink target for $f ($domain)" >&2; return 1; }
                ln -sf "$tgt" "$live_dir/$f" || { echo "Error: Could not restore ACME symlink $f for $domain" >&2; return 1; }
            elif [[ -f "$snap_dir/live/$f" ]]; then
                cp -p "$snap_dir/live/$f" "$live_dir/$f" || { echo "Error: Could not restore ACME live file $f for $domain" >&2; return 1; }
                if [[ "$f" == "privkey.pem" ]]; then
                    chmod 0600 "$live_dir/$f" 2>/dev/null || { echo "Error: Could not secure restored live private key for $domain" >&2; return 1; }
                else
                    chmod 0644 "$live_dir/$f" 2>/dev/null || { echo "Error: Could not set restored live certificate permissions for $domain" >&2; return 1; }
                fi
            fi
        done
    fi

    local fullchain="$live_dir/fullchain.pem"
    local privkey="$live_dir/privkey.pem"
    if [[ ! -s "$fullchain" || ! -s "$privkey" ]]; then
        echo "Error: Restored certificate or private key missing for $domain" >&2
        return 1
    fi

    if ! openssl x509 -in "$fullchain" -noout 2>/dev/null; then
        echo "Error: Restored certificate for $domain is corrupted" >&2
        return 1
    fi

    local pub_from_cert pub_from_key
    pub_from_cert=$(openssl x509 -in "$fullchain" -noout -pubkey 2>/dev/null || true)
    pub_from_key=$(openssl pkey -in "$privkey" -pubout 2>/dev/null || true)
    if [[ -z "$pub_from_cert" || "$pub_from_cert" != "$pub_from_key" ]]; then
        echo "Error: Restored certificate and private key public key mismatch for $domain" >&2
        return 1
    fi

    local exp_serial exp_fingerprint cur_serial cur_fingerprint
    exp_serial=$(python3 -c "import json; print(json.load(open('$meta_file', encoding='utf-8')).get('serial', ''))") || { echo "Error: Could not read snapshot certificate serial for $domain" >&2; return 1; }
    exp_fingerprint=$(python3 -c "import json; print(json.load(open('$meta_file', encoding='utf-8')).get('fingerprint', ''))") || { echo "Error: Could not read snapshot certificate fingerprint for $domain" >&2; return 1; }
    if [[ -z "$exp_serial" || -z "$exp_fingerprint" ]]; then
        echo "Error: ACME snapshot is missing certificate identity metadata for $domain" >&2
        return 1
    fi
    if [[ -n "$exp_serial" ]]; then
        cur_serial=$(openssl x509 -in "$fullchain" -noout -serial 2>/dev/null) || { echo "Error: Could not read restored certificate serial for $domain" >&2; return 1; }
        if [[ "$cur_serial" != "$exp_serial" ]]; then
            echo "Error: Restored certificate serial ($cur_serial) does not match snapshot ($exp_serial)" >&2
            return 1
        fi
    fi
    if [[ -n "$exp_fingerprint" ]]; then
        cur_fingerprint=$(openssl x509 -in "$fullchain" -noout -fingerprint -sha256 2>/dev/null) || { echo "Error: Could not read restored certificate fingerprint for $domain" >&2; return 1; }
        if [[ "$cur_fingerprint" != "$exp_fingerprint" ]]; then
            echo "Error: Restored certificate fingerprint ($cur_fingerprint) does not match snapshot ($exp_fingerprint)" >&2
            return 1
        fi
    fi

    echo "ACME lineage for $domain successfully restored and verified." >&2
    return 0
}

cleanup_acme_snapshot() {
    local transaction_id="$1"
    local domain="$2"
    local recovery_root="${3:-/var/lib/gowave-auto-nginx/recovery}"

    local snap_dir="${recovery_root}/${transaction_id}/acme/${domain}"
    if [[ -d "$snap_dir" ]]; then
        rm -rf "$snap_dir"
    fi
}
