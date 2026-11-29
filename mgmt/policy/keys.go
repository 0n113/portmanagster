package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/safing/jess"
)

// TypeKeyStatement is the value of KeyStatement.Type.
const TypeKeyStatement = "key-statement"

// Actions of a key statement.
const (
	// KeyRotate replaces the offline key with KeyStatement.Key.
	KeyRotate = "rotate"
	// KeyOff turns offline signing off.
	KeyOff = "off"
)

// ErrBadStatement is returned for a key statement that is not valid.
var ErrBadStatement = errors.New("not a valid key statement")

// KeyStatement is signed with an offline key and replaces it with another
// one or turns offline signing off. A client that pinned the offline key
// follows the statements signed with it, see FollowChain; without such a
// statement a client never gives up its pin.
type KeyStatement struct {
	Type   string `json:"type"`
	Action string `json:"action"`
	// Key is the new public offline key in jess text format (KeyRotate).
	Key    string    `json:"key,omitempty"`
	Signed time.Time `json:"signed"`
}

// SignKeyStatement signs a key statement with the current offline key.
func SignKeyStatement(st *KeyStatement, key *jess.Signet, now time.Time) ([]byte, error) {
	st.Type = TypeKeyStatement
	st.Signed = now.UTC().Truncate(time.Second)
	err := st.check()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return nil, fmt.Errorf("serialize: %w", err)
	}
	return signJSON(data, key)
}

// ParseKeyStatement parses a key statement without checking its signature.
func ParseKeyStatement(data []byte) (*KeyStatement, error) {
	st := &KeyStatement{}
	err := json.Unmarshal(data, st)
	if err != nil {
		return nil, fmt.Errorf("parse key statement: %w", err)
	}
	return st, st.check()
}

// VerifyKeyStatement checks the signature of a key statement against an
// offline key and returns it.
func VerifyKeyStatement(data []byte, key *jess.Signet) (*KeyStatement, error) {
	err := verifyJSON(data, key)
	if err != nil {
		return nil, fmt.Errorf("key statement signature: %w", err)
	}
	return ParseKeyStatement(data)
}

func (st *KeyStatement) check() error {
	if st.Type != TypeKeyStatement {
		return ErrBadStatement
	}
	switch st.Action {
	case KeyRotate:
		_, err := jess.RecipientFromTextFormat(st.Key)
		if err != nil {
			return fmt.Errorf("%w: new key: %w", ErrBadStatement, err)
		}
	case KeyOff:
		if st.Key != "" {
			return fmt.Errorf("%w: key in an off statement", ErrBadStatement)
		}
	default:
		return fmt.Errorf("%w: action %q", ErrBadStatement, st.Action)
	}
	return nil
}

// FollowChain returns the offline key in force for a client that pinned
// the given key, after the key statements of the chain (in the order they
// were made): every statement signed with the current key moves on to the
// new key; an off statement ends offline signing (""). Statements signed
// with other keys are skipped, they come before the pin of this client.
func FollowChain(pinned string, chain [][]byte) (string, error) {
	current := pinned
	for _, data := range chain {
		key, err := jess.RecipientFromTextFormat(current)
		if err != nil {
			return "", fmt.Errorf("offline key: %w", err)
		}
		st, err := VerifyKeyStatement(data, key)
		if err != nil {
			continue
		}
		if st.Action == KeyOff {
			return "", nil
		}
		current = st.Key
	}
	return current, nil
}
