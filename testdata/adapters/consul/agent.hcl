# Consul agent configuration
datacenter = "dc1"
node_name  = "consul-client-0"

tls {
  defaults {
    verify_incoming = true
    verify_outgoing = true
    tls_min_version = "TLSv1_3"
    tls_ecdh_curves = ["X25519", "P-256"]
  }
}
