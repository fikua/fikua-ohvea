package sign

import (
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// ErrBusy says that the limit of new signatures is reached.
var ErrBusy = errors.New("sign: too many new signatures")

// Limits of Answers.
const (
	maxKept      = 1000
	maxPerMinute = 60
)

// Answers signs payloads and keeps the result, so a public API does not turn
// every request into a call to Fikua Sign. The same payload gets the same
// bytes until the hour changes (Start), and new signatures have a limit per
// minute.
type Answers struct {
	sign func(payload []byte) ([]byte, error)
	now  func() time.Time

	flight singleflight.Group

	mu     sync.Mutex
	hour   time.Time
	kept   map[[sha256.Size]byte][]byte
	minute time.Time
	count  int
}

// NewAnswers signs with sign and reads the time from now.
func NewAnswers(sign func([]byte) ([]byte, error), now func() time.Time) *Answers {
	return &Answers{sign: sign, now: now, kept: map[[sha256.Size]byte][]byte{}}
}

// Start is the start of the current hour: the iat of every answer.
func (a *Answers) Start() time.Time { return a.now().UTC().Truncate(time.Hour) }

// Sign returns the JWS of payload, a kept one when there is. Equal requests at
// the same time share one signature.
func (a *Answers) Sign(payload []byte) ([]byte, error) {
	key := sha256.Sum256(payload)
	if jws, ok := a.get(key); ok {
		return jws, nil
	}
	v, err, _ := a.flight.Do(string(key[:]), func() (any, error) {
		if jws, ok := a.get(key); ok {
			return jws, nil
		}
		if !a.allow() {
			return nil, ErrBusy
		}
		jws, err := a.sign(payload)
		if err != nil {
			return nil, err
		}
		a.put(key, jws)
		return jws, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]byte), nil
}

func (a *Answers) get(key [sha256.Size]byte) ([]byte, bool) {
	hour := a.Start()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.hour.Equal(hour) {
		a.hour = hour
		clear(a.kept)
	}
	jws, ok := a.kept[key]
	return jws, ok
}

func (a *Answers) put(key [sha256.Size]byte, jws []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.kept) >= maxKept {
		clear(a.kept)
	}
	a.kept[key] = jws
}

// allow counts one new signature in the current minute.
func (a *Answers) allow() bool {
	minute := a.now().Truncate(time.Minute)
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.minute.Equal(minute) {
		a.minute, a.count = minute, 0
	}
	if a.count >= maxPerMinute {
		return false
	}
	a.count++
	return true
}
