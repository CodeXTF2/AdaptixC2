package main

import "errors"

type unsupportedConnector struct {
	baseConnector
	name string
}

func (c *unsupportedConnector) SetProfile(cfg *agentConfig, beat []byte) error {
	return errors.New(c.name + " connector is not ported to native Go yet")
}

func (c *unsupportedConnector) Exchange(plain []byte, sessionKey []byte) {}
func (c *unsupportedConnector) UpdateSessionKey(sessionKey []byte)       {}
func (c *unsupportedConnector) RecvData() []byte                         { return nil }
func (c *unsupportedConnector) RecvClear()                               {}
func (c *unsupportedConnector) Close() error                             { return nil }
