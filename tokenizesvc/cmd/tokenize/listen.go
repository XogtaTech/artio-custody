package main

import (
	"fmt"
	"net"

	"github.com/xogtatech/artio-custody/core/tlsconf"
)

// checkListener refuses a listener another machine can reach unless its
// callers must present a certificate. The API checks no other credential:
// whoever connects can learn a card number's token and mint new ones.
//
// Only a loopback IP literal and "localhost" count as loopback. An empty host
// and the wildcards listen on every interface, and another name is not
// resolved, because what it resolves to can change after this check. There is
// no opt-out: a container network is a network, and its other members are the
// callers this keeps out.
func checkListener(addr, clientCA string, serveTLS bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("-addr %q is not host:port: %w", addr, err)
	}
	if tlsconf.IsLoopbackHost(host) {
		return nil
	}
	if clientCA == "" {
		return fmt.Errorf("refusing to listen on -addr %q without -client-ca: it is not a loopback "+
			"address, and a client certificate is the only credential this service checks. Pass "+
			"-client-ca with the CA that signs its callers' certificates, or listen on 127.0.0.1", addr)
	}
	if !serveTLS {
		return fmt.Errorf("refusing to listen on -addr %q without -tls-cert and -tls-key: it is not a "+
			"loopback address, and over plaintext -client-ca checks nothing", addr)
	}
	return nil
}
