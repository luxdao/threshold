// Package keygen implements the LSS key generation protocol.
package keygen

import (
	"lux.network/threshold/internal/round"
	"lux.network/threshold/pkg/math/curve"
	"lux.network/threshold/pkg/party"
	"lux.network/threshold/pkg/pool"
	"lux.network/threshold/pkg/protocol"
	"lux.network/threshold/protocols/lss/config"
)

// Start initiates the LSS key generation protocol.
func Start(selfID party.ID, participants []party.ID, threshold int, group curve.Curve, pl *pool.Pool) protocol.StartFunc {
	return func(sessionID []byte) (round.Session, error) {
		info := round.Info{
			ProtocolID:       "lss/keygen",
			FinalRoundNumber: 3,
			SelfID:           selfID,
			PartyIDs:         participants,
			Threshold:        threshold,
			Group:            group,
		}

		helper, err := round.NewSession(info, sessionID, pl)
		if err != nil {
			return nil, err
		}

		return &round1{
			Base: helper,
			// sync.Map fields are zero-initialized and don't need explicit initialization
		}, nil
	}
}

// Result contains the final output of the keygen protocol
type Result struct {
	Config *config.Config
}
