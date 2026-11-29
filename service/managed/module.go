// Package managed is the client of the portmanagster management server: it
// enrolls this computer, pulls its signed policy and applies it. It does
// nothing until the computer is enrolled.
package managed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/safing/jess"

	"github.com/safing/portmaster/base/api"
	"github.com/safing/portmaster/base/info"
	"github.com/safing/portmaster/base/log"
	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/service/mgr"
	"github.com/safing/portmaster/service/netquery"
)

// PullInterval is the time between two policy pulls.
const PullInterval = 5 * time.Minute

var (
	errOnlyOne     = errors.New("only one instance allowed")
	errNotEnrolled = errors.New("this computer is not enrolled")
	// errPolicyTooLarge is returned for a policy file over maxPolicySize.
	errPolicyTooLarge = errors.New("policy file too large")
)

// Managed is the management client module.
type Managed struct {
	mgr      *mgr.Manager
	instance instance
	dir      stateDir
	applier  applier
	// coreStatus returns the core/status data for the reports; nil in tests.
	coreStatus func() any
	// blocked returns the blocked connections for the block summary; nil
	// in tests.
	blocked blockSource
	// apps returns the apps with allowed connections, sent with the block
	// summary; nil in tests.
	apps appSource
	// blocksUntil is the end of the last block summary the server got.
	blocksUntil time.Time
	// contacts returns the connections of the backup agents; nil in tests.
	contacts contactSource
	// backupsUntil is the end of the last backup state the server got.
	backupsUntil time.Time

	// lock serializes enroll, leave and pulls.
	lock   sync.Mutex
	puller *mgr.WorkerMgr

	statusLock sync.Mutex
	status     Status
}

// Status is the state of the management client, shown by
// "portmaster-core manage status".
type Status struct {
	Enrolled       bool      `json:"enrolled"`
	Server         string    `json:"server,omitempty"`
	ComputerID     string    `json:"computerId,omitempty"`
	Group          string    `json:"group,omitempty"`
	AppliedVersion uint64    `json:"appliedVersion,omitempty"`
	LastPull       time.Time `json:"lastPull,omitzero"`
	LastSuccess    time.Time `json:"lastSuccess,omitzero"`
	LastError      string    `json:"lastError,omitempty"`
	LastReport     time.Time `json:"lastReport,omitzero"`
	// LastImport is the time of the last policy applied from a file
	// (manage import), for networks without a connection to the server.
	LastImport time.Time `json:"lastImport,omitzero"`
	// LastReportError is the error of the last report, empty if it was sent.
	LastReportError string `json:"lastReportError,omitempty"`
	// Overridden lists the policy defaults (unlocked settings) a local
	// admin set to another value.
	Overridden []string `json:"overridden,omitempty"`
	// Refused lists the policy settings that are not in force (invalid
	// value or unknown setting).
	Refused []string `json:"refused,omitempty"`
	// BlockSummary is set when the policy asks for a summary of the
	// blocked connections in the reports; the app shows a notice.
	BlockSummary bool `json:"blockSummary,omitempty"`
	// BackupApps are the backup agents whose last connection is reported.
	BackupApps []string `json:"backupApps,omitempty"`
	// OfflineKeyFP is the fingerprint of the pinned offline key; the
	// computer applies only policies signed with it.
	OfflineKeyFP string `json:"offlineKeyFp,omitempty"`
	// PolicyKeyFP is the fingerprint of the pinned policy key of the
	// server; NextPolicyKeyFP the one of the next key while the server
	// rotates it.
	PolicyKeyFP     string `json:"policyKeyFp,omitempty"`
	NextPolicyKeyFP string `json:"nextPolicyKeyFp,omitempty"`
	// CertExpires is the end of the validity of the client certificate; it
	// is renewed when a third of its validity is left.
	CertExpires time.Time `json:"certExpires,omitzero"`
}

type instance interface {
	DataDir() string
	// CoreStatus returns the health of the Portmaster (core/status) for
	// the reports.
	CoreStatus() any
	// BlockedConnections returns the blocked connections that started in
	// [since, until), for the block summary.
	BlockedConnections(ctx context.Context, since, until time.Time, limit int) ([]netquery.BlockedConn, error)
	// ConnectedApps returns the apps with allowed connections that started
	// in [since, until), for the app list sent with the block summary.
	ConnectedApps(ctx context.Context, since, until time.Time, limit int) ([]netquery.ConnectedApp, error)
	// AppContacts returns the last allowed connections of the apps, for
	// the backup state.
	AppContacts(ctx context.Context, apps []string, since, until time.Time, limit int) ([]netquery.AppContact, error)
}

var shimLoaded atomic.Bool

// New returns the management client module.
func New(instance instance) (*Managed, error) {
	if !shimLoaded.CompareAndSwap(false, true) {
		return nil, errOnlyOne
	}
	m := &Managed{
		mgr:      mgr.New("Managed"),
		instance: instance,
		dir:      stateDir(filepath.Join(instance.DataDir(), stateDirName)),
		applier:  coreApplier{},

		coreStatus: instance.CoreStatus,
		blocked:    instance.BlockedConnections,
		apps:       instance.ConnectedApps,
		contacts:   instance.AppContacts,
	}
	err := m.registerAPI()
	if err != nil {
		return nil, err
	}
	// Set the policy layer before the other modules start, so that no
	// worker ever sees the values without the policy. The profiles are
	// imported in Start, when the database is available.
	if m.dir.enrolled() {
		err = m.applyStored(false)
		if err != nil {
			log.Warningf("managed: failed to apply the stored policy: %s", err)
		}
	}
	return m, nil
}

// Manager returns the module manager.
func (m *Managed) Manager() *mgr.Manager {
	return m.mgr
}

// Start applies the stored policy and starts the pulls.
func (m *Managed) Start() error {
	m.puller = m.mgr.NewWorkerMgr("policy pull", m.pullWorker, nil)
	if !m.dir.enrolled() {
		return nil
	}
	// Apply the last policy first, so the computer is configured even when
	// the server cannot be reached.
	err := m.applyStored(true)
	if err != nil {
		log.Warningf("managed: failed to apply the stored policy: %s", err)
	}
	m.puller.Go()
	m.puller.Repeat(PullInterval)
	return nil
}

// Stop stops the pulls.
func (m *Managed) Stop() error {
	if m.puller != nil {
		m.puller.Stop()
	}
	return nil
}

// offlineKeyFP returns the fingerprint of an offline key in jess text
// format, or "" if there is none or it cannot be read.
func keyFP(text string) string {
	if text == "" {
		return ""
	}
	key, err := jess.RecipientFromTextFormat(text)
	if err != nil {
		return ""
	}
	fp, err := policy.KeyFingerprint(key)
	if err != nil {
		return ""
	}
	return fp
}

// Status returns the current status.
func (m *Managed) Status() Status {
	m.statusLock.Lock()
	defer m.statusLock.Unlock()
	s := m.status
	s.Enrolled = m.dir.enrolled()
	st, err := m.dir.loadState()
	if err == nil {
		s.Server, s.ComputerID, s.AppliedVersion = st.Server, st.ComputerID, st.AppliedVersion
		s.OfflineKeyFP = keyFP(st.OfflineKey)
		s.PolicyKeyFP, s.NextPolicyKeyFP = keyFP(st.PolicyKey), keyFP(st.NextPolicyKey)
		if cert, err := m.dir.clientCert(); err == nil { //nolint:noinlineerr // Optional field.
			s.CertExpires = cert.NotAfter.UTC()
		}
	}
	return s
}

// Enroll enrolls this computer and pulls the first policy.
func (m *Managed) Enroll(ctx context.Context, r *EnrollRequest) (Status, error) {
	m.lock.Lock()
	err := enroll(ctx, m.dir, r, time.Now())
	m.lock.Unlock()
	if err != nil {
		return m.Status(), err
	}
	log.Infof("managed: enrolled at %s", r.Server)
	err = m.pull(ctx)
	if errors.Is(err, errNoPolicyYet) {
		// The enrollment worked; the policy comes with a later pull. The
		// status keeps the error.
		log.Infof("managed: %s", err)
		err = nil
	}
	if m.puller != nil {
		m.puller.Repeat(PullInterval)
	}
	return m.Status(), err
}

// Import verifies and applies a signed policy from a file, for computers
// without a connection to the server: the policy the server exports with
// "computer export-policy". It is checked like a pulled policy (signature
// of the pinned key, this computer, not older than the applied one).
func (m *Managed) Import(data []byte) (Status, error) {
	if len(data) > maxPolicySize {
		return m.Status(), errPolicyTooLarge
	}
	m.lock.Lock()
	defer m.lock.Unlock()
	if !m.dir.enrolled() {
		return m.Status(), errNotEnrolled
	}
	st, err := m.dir.loadState()
	if err != nil {
		return m.Status(), err
	}
	err = m.verifyAndApply(st, data, true, true)
	if err != nil {
		log.Warningf("managed: policy import failed: %s", err)
		return m.Status(), err
	}
	m.statusLock.Lock()
	m.status.LastImport = time.Now()
	m.statusLock.Unlock()
	log.Infof("managed: imported policy %d from a file", st.AppliedVersion)
	return m.Status(), nil
}

// Leave removes the enrollment. The values of the last applied policy stay
// as user settings, which the user may change from then on.
func (m *Managed) Leave() error {
	m.lock.Lock()
	defer m.lock.Unlock()
	if !m.dir.enrolled() {
		return errNotEnrolled
	}
	p, err := m.storedPolicy()
	if err != nil {
		// Leaving must work even if the stored policy is broken.
		log.Warningf("managed: stored policy not kept: %s", err)
		p = nil
	}
	err = leavePolicy(m.applier, p)
	if err != nil {
		return fmt.Errorf("keep the policy values: %w", err)
	}
	err = m.dir.remove()
	if err != nil {
		return err
	}
	m.statusLock.Lock()
	m.status = Status{}
	m.blocksUntil = time.Time{}
	m.backupsUntil = time.Time{}
	m.statusLock.Unlock()
	log.Info("managed: left the management server")
	return nil
}

func (m *Managed) pullWorker(w *mgr.WorkerCtx) error {
	if !m.dir.enrolled() {
		return nil
	}
	err := m.pull(w.Ctx())
	if err != nil {
		// Logged by pull; the stored policy stays in force.
		return nil //nolint:nilerr // Not an error of the worker.
	}
	return nil
}

// pull fetches, verifies and applies the policy.
func (m *Managed) pull(ctx context.Context) error {
	m.lock.Lock()
	defer m.lock.Unlock()

	now := time.Now()
	err := m.pullLocked(ctx)
	m.statusLock.Lock()
	m.status.LastPull = now
	if err != nil {
		m.status.LastError = err.Error()
	} else {
		m.status.LastError = ""
		m.status.LastSuccess = now
	}
	m.statusLock.Unlock()
	if err != nil {
		log.Warningf("managed: policy pull failed: %s", err)
	}
	if err == nil || errors.Is(err, errNoPolicyYet) {
		// The server is reachable with the current certificate.
		m.renewIfDue(ctx)
	}
	m.reportLocked(ctx)
	return err
}

// reportLocked sends the report of the last pull to the server. Errors are
// only logged and shown in the status: the policy is in force either way.
func (m *Managed) reportLocked(ctx context.Context) {
	st, err := m.dir.loadState()
	if err != nil {
		return
	}
	m.statusLock.Lock()
	r := &policy.Report{
		Type:           policy.TypeReport,
		Time:           time.Now().UTC().Truncate(time.Second),
		AppliedVersion: st.AppliedVersion,
		CoreVersion:    info.Version(),
		Overridden:     m.status.Overridden,
		Refused:        m.status.Refused,
		Error:          m.status.LastError,

		PolicyKeyFP:     keyFP(st.PolicyKey),
		NextPolicyKeyFP: keyFP(st.NextPolicyKey),
	}
	withBlocks := m.status.BlockSummary
	backupApps := m.status.BackupApps
	m.statusLock.Unlock()
	if m.coreStatus != nil {
		data, err := json.Marshal(m.coreStatus())
		if err == nil {
			r.Status = data
		}
	}
	if withBlocks && m.blocked != nil {
		since := blockWindowStart(m.blocksUntil, r.Time)
		conns, err := m.blocked(ctx, since, r.Time, maxBlockedRows)
		if err != nil {
			log.Warningf("managed: block summary: %s", err)
		} else {
			r.Blocks, r.BlocksSince = summarizeBlocks(conns), since
		}
		if m.apps != nil {
			apps, err := m.apps(ctx, since, r.Time, maxBlockedRows)
			if err != nil {
				log.Warningf("managed: app list: %s", err)
			} else {
				r.Apps = summarizeApps(apps)
			}
		}
	}

	var backupsOK bool
	r.Backups, backupsOK = m.backupState(ctx, backupApps, r.Time)

	err = sendReport(ctx, m.dir, st, r)
	m.statusLock.Lock()
	defer m.statusLock.Unlock()
	if err != nil {
		m.status.LastReportError = err.Error()
		log.Debugf("managed: report failed: %s", err)
		return
	}
	m.status.LastReport = r.Time
	m.status.LastReportError = ""
	if !r.BlocksSince.IsZero() {
		m.blocksUntil = r.Time
	}
	if backupsOK {
		m.backupsUntil = r.Time
	}
}

func (m *Managed) pullLocked(ctx context.Context) error {
	st, err := m.dir.loadState()
	if err != nil {
		return err
	}
	data, err := fetchPolicy(ctx, m.dir, st)
	if err != nil {
		return err
	}
	return m.verifyAndApply(st, data, true, true)
}

// applyStored applies the stored policy again; the profiles only if
// withProfiles is set.
func (m *Managed) applyStored(withProfiles bool) error {
	m.lock.Lock()
	defer m.lock.Unlock()
	st, err := m.dir.loadState()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(m.dir.path(filePolicy))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if withProfiles {
		// Force the profiles to be imported again: they may have been
		// changed while the Portmaster was not running.
		st.AppliedProfilesHash = ""
	}
	return m.verifyAndApply(st, data, false, withProfiles)
}

// storedPolicy returns the verified stored policy, or nil if there is none.
func (m *Managed) storedPolicy() (*policy.Policy, error) {
	st, err := m.dir.loadState()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(m.dir.path(filePolicy))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil //nolint:nilnil // No policy is not an error.
	}
	if err != nil {
		return nil, err
	}
	p, _, err := verifyPinned(st, data)
	if err != nil {
		return nil, err
	}
	p, _, err = policy.Open(p, st.Pins)
	return p, err
}

// verifyPinned verifies a policy with the pinned policy key or, while the
// server rotates its key, with the next one; promoted tells that the next
// key signed it.
func verifyPinned(st *State, data []byte) (p *policy.Policy, promoted bool, err error) {
	pk, err := jess.RecipientFromTextFormat(st.PolicyKey)
	if err != nil {
		return nil, false, fmt.Errorf("pinned policy key: %w", err)
	}
	p, err = policy.Verify(data, pk, st.ComputerID)
	if err == nil || st.NextPolicyKey == "" {
		return p, false, err
	}
	next, nextErr := jess.RecipientFromTextFormat(st.NextPolicyKey)
	if nextErr != nil {
		return nil, false, err
	}
	p, nextErr = policy.Verify(data, next, st.ComputerID)
	if nextErr != nil {
		return nil, false, err
	}
	return p, true, nil
}

func (m *Managed) verifyAndApply(st *State, data []byte, store, withProfiles bool) error {
	p, promoted, err := verifyPinned(st, data)
	if err != nil {
		return fmt.Errorf("policy refused: %w", err)
	}
	err = policy.CheckVersion(p, st.AppliedVersion)
	if err != nil {
		return fmt.Errorf("policy refused: %w", err)
	}
	// With offline signing the content comes from the group policy signed
	// with the offline key; the server cannot change it.
	p, pins, err := policy.Open(p, st.Pins)
	if err != nil {
		return fmt.Errorf("policy refused: %w", err)
	}

	res, hash, err := applyPolicy(m.applier, p, st.AppliedProfilesHash, withProfiles)
	if err != nil {
		return fmt.Errorf("apply policy %d: %w", p.Version, err)
	}
	if p.Version != st.AppliedVersion || res.Profiles > 0 {
		log.Infof("managed: applied policy %d: %d settings (%d locked), %d profiles imported", p.Version, len(p.Settings), len(p.Locked), res.Profiles)
	}
	// Early at boot not all settings are registered yet; they are checked
	// again by the full apply in Start.
	if len(res.Refused) > 0 && withProfiles {
		log.Warningf("managed: policy %d: not in force: %v", p.Version, res.Refused)
	}

	if store {
		err = m.dir.writeFile(filePolicy, data)
		if err != nil {
			return err
		}
	}
	st.AppliedVersion = p.Version
	switch {
	case pins.OfflineKey == st.OfflineKey:
	case st.OfflineKey == "":
		log.Infof("managed: pinned the offline key %s", keyFP(pins.OfflineKey))
	case pins.OfflineKey == "":
		log.Infof("managed: offline signing turned off with a statement of the offline key %s", keyFP(st.OfflineKey))
	default:
		log.Infof("managed: the offline key was rotated, now pinned: %s", keyFP(pins.OfflineKey))
	}
	st.Pins = pins
	if promoted {
		log.Infof("managed: the server rotated its policy key, now pinned: %s", keyFP(st.NextPolicyKey))
		st.PolicyKey = st.NextPolicyKey
	}
	// The next key comes from a policy signed with a pinned key.
	st.NextPolicyKey = p.NextPolicyKey
	if st.NextPolicyKey == st.PolicyKey {
		st.NextPolicyKey = ""
	}
	if withProfiles {
		st.AppliedProfilesHash = hash
	}
	err = m.dir.saveState(st)
	if err != nil {
		return err
	}

	m.statusLock.Lock()
	m.status.Group = p.Group
	m.status.Overridden = res.Overridden
	m.status.Refused = res.Refused
	m.status.BlockSummary = p.BlockSummary
	m.status.BackupApps = p.BackupApps
	m.statusLock.Unlock()
	return nil
}

func (m *Managed) registerAPI() error {
	err := api.RegisterEndpoint(api.Endpoint{
		Name:        "Management Status",
		Description: "Shows whether this computer is managed by a portmanagster server and the state of its policy.",
		Path:        "managed/status",
		Read:        api.PermitUser,
		StructFunc: func(_ *api.Request) (any, error) {
			return m.Status(), nil
		},
	})
	if err != nil {
		return err
	}
	err = api.RegisterEndpoint(api.Endpoint{
		Name:        "Enroll",
		Description: "Enrolls this computer at a portmanagster server with a one-time token.",
		Path:        "managed/enroll",
		Write:       api.PermitAdmin,
		StructFunc: func(ar *api.Request) (any, error) {
			var r EnrollRequest
			err := json.Unmarshal(ar.InputData, &r)
			if err != nil {
				return nil, fmt.Errorf("invalid enroll request: %w", err)
			}
			return m.Enroll(ar.Context(), &r)
		},
	})
	if err != nil {
		return err
	}
	err = api.RegisterEndpoint(api.Endpoint{
		Name:        "Pull Policy",
		Description: "Pulls and applies the policy now and sends a report.",
		Path:        "managed/pull",
		Write:       api.PermitAdmin,
		StructFunc: func(ar *api.Request) (any, error) {
			if !m.dir.enrolled() {
				return nil, errNotEnrolled
			}
			err := m.pull(ar.Context())
			if err != nil {
				return nil, err
			}
			return m.Status(), nil
		},
	})
	if err != nil {
		return err
	}
	err = api.RegisterEndpoint(api.Endpoint{
		Name:        "Import Policy",
		Description: "Verifies and applies a signed policy from a file (exported on the server with computer export-policy).",
		Path:        "managed/import",
		Write:       api.PermitAdmin,
		StructFunc: func(ar *api.Request) (any, error) {
			return m.Import(ar.InputData)
		},
	})
	if err != nil {
		return err
	}
	return api.RegisterEndpoint(api.Endpoint{
		Name:        "Leave Management",
		Description: "Removes the enrollment of this computer. The applied settings stay.",
		Path:        "managed/leave",
		Write:       api.PermitAdmin,
		StructFunc: func(_ *api.Request) (any, error) {
			err := m.Leave()
			if err != nil {
				return nil, err
			}
			return m.Status(), nil
		},
	})
}
