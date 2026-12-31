export interface OptionCatalogItem {
  scope: ('global' | 'listener' | 'backend')[]
  target?: 'section' | 'bind'
  directive: string
  label: string
  placeholder?: string
  help?: string
}

// Catalog of raw Angie directives offered by the options escape hatch.
// `scope` maps to emission context: global → http{}, listener → server{}
// (or the `listen` line when target is 'bind'), backend → upstream{}.
export const ANGIE_OPTION_CATALOG: OptionCatalogItem[] = [
  // Global / http-context — request handling
  { scope: ['global'], directive: 'client_max_body_size', label: 'Max body size', placeholder: '16m', help: 'Maximum request body size (413 above).' },
  { scope: ['global'], directive: 'client_header_timeout', label: 'Header timeout', placeholder: '60s', help: 'Timeout for reading the request header.' },
  { scope: ['global'], directive: 'client_body_timeout', label: 'Body timeout', placeholder: '60s', help: 'Timeout between successive body reads.' },
  { scope: ['global'], directive: 'keepalive_timeout', label: 'Keepalive timeout', placeholder: '75s', help: 'Idle keep-alive timeout (second value = Keep-Alive header).' },
  { scope: ['global'], directive: 'send_timeout', label: 'Send timeout', placeholder: '60s', help: 'Response write timeout to the client.' },
  { scope: ['global'], directive: 'large_client_header_buffers', label: 'Large header buffers', placeholder: '4 16k', help: 'Buffers for request lines/headers beyond 8k.' },
  { scope: ['global'], directive: 'ignore_invalid_headers', label: 'Ignore invalid headers', placeholder: 'on', help: 'Drop headers with invalid names.' },
  { scope: ['global'], directive: 'underscores_in_headers', label: 'Underscores in headers', placeholder: 'on', help: 'Allow underscores in header names.' },
  { scope: ['global'], directive: 'merge_slashes', label: 'Merge slashes', placeholder: 'on', help: 'Collapse adjacent slashes in the URI.' },
  { scope: ['global'], directive: 'absolute_redirect', label: 'Absolute redirect', placeholder: 'off', help: 'Emit relative redirects (scheme-relative).' },
  { scope: ['global'], directive: 'server_name_in_redirect', label: 'Server name in redirect', placeholder: 'on', help: 'Use primary server_name in redirects.' },
  { scope: ['global'], directive: 'port_in_redirect', label: 'Port in redirect', placeholder: 'off', help: 'Include the port in absolute redirects.' },
  { scope: ['global'], directive: 'msie_padding', label: 'MSIE padding', placeholder: 'off', help: 'Legacy padding for short error responses.' },

  // Global / http-context — performance
  { scope: ['global'], directive: 'sendfile', label: 'Sendfile', placeholder: 'on', help: 'Zero-copy file serving.' },
  { scope: ['global'], directive: 'tcp_nopush', label: 'TCP nopush', placeholder: 'on', help: 'Send headers + file in one packet (with sendfile).' },
  { scope: ['global'], directive: 'tcp_nodelay', label: 'TCP nodelay', placeholder: 'on', help: 'Disable Nagle on keep-alive connections.' },
  { scope: ['global'], directive: 'aio', label: 'Async I/O', placeholder: 'threads', help: 'Async file I/O (threads uses the thread pool).' },
  { scope: ['global'], directive: 'directio', label: 'Direct I/O', placeholder: '4m', help: 'Bypass OS cache for files above this size.' },
  { scope: ['global'], directive: 'open_file_cache', label: 'Open file cache', placeholder: 'max=10000 inactive=60s', help: 'Cache open file descriptors.' },
  { scope: ['global'], directive: 'output_buffers', label: 'Output buffers', placeholder: '2 32k', help: 'Buffers for reading responses from disk.' },
  { scope: ['global'], directive: 'variables_hash_max_size', label: 'Variables hash size', placeholder: '2048', help: 'Max size of the variables hash table.' },
  { scope: ['global'], directive: 'map_hash_max_size', label: 'Map hash size', placeholder: '4096', help: 'Max entries hash size for map blocks.' },
  { scope: ['global'], directive: 'types_hash_max_size', label: 'Types hash size', placeholder: '2048', help: 'MIME types hash size.' },

  // Global / http-context — TLS sessions
  { scope: ['global'], directive: 'ssl_session_cache', label: 'SSL session cache', placeholder: 'shared:SSL:10m', help: 'Session cache mode/size (shared survives reloads).' },
  { scope: ['global'], directive: 'ssl_session_timeout', label: 'SSL session timeout', placeholder: '10m', help: 'Session reuse lifetime.' },
  { scope: ['global'], directive: 'ssl_session_tickets', label: 'SSL session tickets', placeholder: 'off', help: 'Disable tickets to force server-side sessions (PFS).' },
  { scope: ['global'], directive: 'ssl_buffer_size', label: 'SSL buffer size', placeholder: '4k', help: 'TLS record buffer (smaller = lower TTFB).' },
  { scope: ['global'], directive: 'ssl_stapling', label: 'OCSP stapling', placeholder: 'on', help: 'Staple OCSP responses (needs resolver + chain).' },
  { scope: ['global'], directive: 'ssl_stapling_verify', label: 'Stapling verify', placeholder: 'on', help: 'Verify stapled OCSP responses.' },

  // Global / http-context — DNS resolution for upstreams
  { scope: ['global'], directive: 'resolver', label: 'Resolver', placeholder: '127.0.0.53 valid=30s', help: 'DNS resolver for runtime name resolution (needs resolvable names in proxy_pass).' },
  { scope: ['global'], directive: 'resolver_timeout', label: 'Resolver timeout', placeholder: '5s', help: 'DNS query timeout.' },

  // Global / http-context — logging
  { scope: ['global'], directive: 'open_log_file_cache', label: 'Log file cache', placeholder: 'max=100 inactive=20s', help: 'Cache open log file descriptors.' },

  // Listener bind-line options (appended to the `listen` directive)
  { scope: ['listener'], target: 'bind', directive: 'backlog=1024', label: 'Backlog', placeholder: 'backlog=2048', help: 'listen(): pending-connection queue size.' },
  { scope: ['listener'], target: 'bind', directive: 'fastopen=256', label: 'TCP Fast Open', placeholder: 'fastopen=256', help: 'Enable TFO with queue depth.' },
  { scope: ['listener'], target: 'bind', directive: 'rcvbuf=32k', label: 'Receive buffer', placeholder: 'rcvbuf=64k', help: 'Socket receive buffer size.' },
  { scope: ['listener'], target: 'bind', directive: 'sndbuf=32k', label: 'Send buffer', placeholder: 'sndbuf=64k', help: 'Socket send buffer size.' },
  { scope: ['listener'], target: 'bind', directive: 'reuseport', label: 'Reuseport', placeholder: '', help: 'Per-worker sockets (one listen line only).' },
  { scope: ['listener'], target: 'bind', directive: 'deferred', label: 'Deferred accept', placeholder: '', help: 'Accept only when data arrives.' },
  { scope: ['listener'], target: 'bind', directive: 'so_keepalive=on', label: 'Socket keepalive', placeholder: 'so_keepalive=30m::10', help: 'TCP keepalive on accepted sockets.' },
  { scope: ['listener'], target: 'bind', directive: 'ipv6only=off', label: 'IPv6 only off', placeholder: '', help: 'Dual-stack on an [::] bind.' },

  // Listener section — server-context directives
  { scope: ['listener'], directive: 'client_max_body_size', label: 'Max body size', placeholder: '64m', help: 'Per-listener body size limit.' },
  { scope: ['listener'], directive: 'keepalive_timeout', label: 'Keepalive timeout', placeholder: '75s', help: 'Per-listener idle keep-alive timeout.' },
  { scope: ['listener'], directive: 'keepalive_requests', label: 'Keepalive requests', placeholder: '1000', help: 'Max requests per keep-alive connection.' },
  { scope: ['listener'], directive: 'send_timeout', label: 'Send timeout', placeholder: '60s', help: 'Per-listener response write timeout.' },
  { scope: ['listener'], directive: 'lingering_close', label: 'Lingering close', placeholder: 'off', help: 'How long to drain client data before closing.' },
  { scope: ['listener'], directive: 'lingering_time', label: 'Lingering time', placeholder: '30s', help: 'Max lingering time.' },
  { scope: ['listener'], directive: 'reset_timedout_connection', label: 'Reset timed-out conn', placeholder: 'on', help: 'RST instead of FIN on timed-out connections.' },
  { scope: ['listener'], directive: 'underscores_in_headers', label: 'Underscores in headers', placeholder: 'on', help: 'Per-listener underscore header handling.' },
  { scope: ['listener'], directive: 'absolute_redirect', label: 'Absolute redirect', placeholder: 'off', help: 'Relative redirects for this listener.' },
  { scope: ['listener'], directive: 'server_tokens', label: 'Server tokens', placeholder: 'off', help: 'Hide the server version in responses.' },
  { scope: ['listener'], directive: 'sub_filter', label: 'Response rewrite', placeholder: '"old" "new"', help: 'Rewrite a string in response bodies (sub module).' },
  { scope: ['listener'], directive: 'gzip_vary', label: 'Gzip vary', placeholder: 'on', help: 'Emit Vary: Accept-Encoding.' },
  { scope: ['listener'], directive: 'early_hints', label: '103 Early Hints', placeholder: 'on', help: 'Send Link: headers as 103 early hints.' },

  // Backend section — upstream-context load balancing
  { scope: ['backend'], directive: 'least_conn', label: 'Least connections', placeholder: '', help: 'Route to the server with fewest active conns.' },
  { scope: ['backend'], directive: 'ip_hash', label: 'IP hash', placeholder: '', help: 'Client-IP-based distribution.' },
  { scope: ['backend'], directive: 'hash', label: 'Hash balancing', placeholder: '$request_uri consistent', help: 'Hash-based balancing (consistent = ketama).' },
  { scope: ['backend'], directive: 'random', label: 'Random balancing', placeholder: 'two least_conn', help: 'Pick random servers (two = power-of-two-choices).' },
  { scope: ['backend'], directive: 'least_time', label: 'Least time', placeholder: 'header', help: 'Fastest-response balancing.' },

  // Backend section — upstream-context connection pooling
  { scope: ['backend'], directive: 'keepalive', label: 'Upstream keepalive', placeholder: '32', help: 'Idle keepalive connections per worker.' },
  { scope: ['backend'], directive: 'keepalive_requests', label: 'Keepalive requests', placeholder: '1000', help: 'Max requests per upstream connection.' },
  { scope: ['backend'], directive: 'keepalive_time', label: 'Keepalive time', placeholder: '1h', help: 'Max lifetime of an upstream keepalive conn.' },
  { scope: ['backend'], directive: 'keepalive_timeout', label: 'Keepalive timeout', placeholder: '60s', help: 'Idle timeout for upstream keepalive conns.' },
  { scope: ['backend'], directive: 'zone', label: 'Shared zone', placeholder: 'backend 64k', help: 'Shared memory zone — keeps LB state across reloads.' },
]

// Catalog of raw HAProxy directives offered on a HAProxy install.
export const HAPROXY_OPTION_CATALOG: OptionCatalogItem[] = [
  { scope: ['global'], directive: 'nbthread', label: 'Threads', placeholder: '4', help: 'Worker threads. Empty leaves the process default.' },
  { scope: ['global'], directive: 'tune.bufsize', label: 'Buffer size', placeholder: '65536', help: 'Bytes held for a request or response body.' },
  { scope: ['global'], directive: 'ssl-default-bind-ciphers', label: 'Bind ciphers', placeholder: 'ECDHE-ECDSA-AES128-GCM-SHA256', help: 'Default TLS cipher list for binds.' },
  { scope: ['listener'], directive: 'timeout client', label: 'Client timeout', placeholder: '50s', help: 'Inactivity timeout on the client side.' },
  { scope: ['listener'], directive: 'option forwardfor', label: 'Forwarded for', placeholder: '', help: 'Add X-Forwarded-For.' },
  { scope: ['backend'], directive: 'timeout server', label: 'Server timeout', placeholder: '50s', help: 'Inactivity timeout on the server side.' },
  { scope: ['backend'], directive: 'option httpchk', label: 'HTTP check', placeholder: '', help: 'Use an HTTP health check.' },
  { scope: ['backend'], directive: 'http-reuse', label: 'HTTP reuse', placeholder: 'safe', help: 'Connection reuse policy.' },
]
