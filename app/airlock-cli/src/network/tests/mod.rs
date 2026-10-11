//! End-to-end tests of the network proxy, one file for each flow. The
//! tests send guest traffic through the proxy to fake upstreams.

mod test_alpn_negotiation;
mod test_answer_scan;
mod test_anthropic_api;
mod test_anthropic_refresh_and_revoke;
mod test_anthropic_sign_in;
mod test_credential_swap;
mod test_github_api;
mod test_github_sign_in;
mod test_github_ssh_port;
mod test_host_socket_forward;
mod test_http1_relay;
mod test_http_upgrade;
mod test_middleware_lua;
mod test_openai_api;
mod test_openai_sign_in;
mod test_policy_rules;
mod test_refresh_racing_sign_out;
mod test_secret_inject;
mod test_service_hosts;
mod test_service_routes;
mod test_temporary_grant;
mod test_tls_mitm;
