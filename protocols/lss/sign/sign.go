// Package sign implements the LSS signing protocol.
package sign

import (
	"fmt"

	"lux.network/threshold/internal/round"
	"lux.network/threshold/pkg/ecdsa"
	"lux.network/threshold/pkg/party"
	"lux.network/threshold/pkg/pool"
	"lux.network/threshold/pkg/protocol"
	"lux.network/threshold/protocols/lss/config"
)

// Start initiates the LSS signing protocol.
func Start(c *config.Config, signers []party.ID, messageHash []byte, pl *pool.Pool) protocol.StartFunc {
	return func(sessionID []byte) (round.Session, error) {
		// Validate that all signers are known parties
		for _, signer := range signers {
			if _, ok := c.Public[signer]; !ok {
				return nil, fmt.Errorf("unknown signer: %s", signer)
			}
		}

		// Validate sufficient signers
		if len(signers) < c.Threshold {
			return nil, fmt.Errorf("insufficient signers: need at least %d, got %d", c.Threshold, len(signers))
		}

		// Validate message hash is 32 bytes
		if len(messageHash) != 32 {
			return nil, fmt.Errorf("lss: message hash must be 32 bytes")
		}

		info := round.Info{
			ProtocolID:       "lss/sign",
			FinalRoundNumber: 3,
			SelfID:           c.ID,
			PartyIDs:         signers,
			Threshold:        len(signers) - 1, // Session threshold is n-1 where n is number of participants
			Group:            c.Group,
		}

		helper, err := round.NewSession(info, sessionID, pl)
		if err != nil {
			return nil, err
		}

		return &round1{
			Base:        helper,
			config:      c,
			signers:     signers,
			messageHash: messageHash,
		}, nil
	}
}

// Result contains the final signature
type Result struct {
	Signature *ecdsa.Signature
}
