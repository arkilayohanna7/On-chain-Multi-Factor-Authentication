;; On-chain Multi-Factor Authentication Smart Contract
;; Version: 1.0.0

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_ALREADY_REGISTERED (err u101))
(define-constant ERR_NOT_REGISTERED (err u102))
(define-constant ERR_INVALID_CODE (err u103))
(define-constant ERR_CODE_EXPIRED (err u104))
(define-constant ERR_ATTEMPTS_EXCEEDED (err u105))

;; Data Variables
(define-data-var max-attempts uint u3)
(define-data-var code-validity-blocks uint u144) ;; ~24 hours in blocks

;; Data Maps
(define-map user-profiles
    principal
    {
        registered: bool,
        recovery-address: (optional principal),
        last-auth-height: uint,
        auth-attempts: uint,
        backup-codes: (list 5 uint),
        device-signatures: (list 3 (buff 65)),
    }
)

(define-map auth-sessions
    principal
    {
        code: uint,
        expiry: uint,
        verified: bool,
    }
)

;; Private Functions
(define-private (validate-auth-code
        (user principal)
        (submitted-code uint)
    )
    (let (
            (session (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED))
            (current-height burn-block-height)
        )
        (asserts! (<= current-height (get expiry session)) ERR_CODE_EXPIRED)
        (asserts! (is-eq (get code session) submitted-code) ERR_INVALID_CODE)
        (ok true)
    )
)

(define-private (increment-auth-attempts (user principal))
    (let (
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
            (current-attempts (+ (get auth-attempts profile) u1))
        )
        (asserts! (< current-attempts (var-get max-attempts))
            ERR_ATTEMPTS_EXCEEDED
        )
        (map-set user-profiles user
            (merge profile { auth-attempts: current-attempts })
        )
        (ok true)
    )
)

(define-private (reset-auth-attempts (user principal))
    (let ((profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED)))
        (map-set user-profiles user (merge profile { auth-attempts: u0 }))
        (ok true)
    )
)

;; Public Functions
(define-public (register-user (recovery-address (optional principal)))
    (let ((user tx-sender))
        (asserts! (is-none (map-get? user-profiles user)) ERR_ALREADY_REGISTERED)
        (map-set user-profiles user {
            registered: true,
            recovery-address: recovery-address,
            last-auth-height: u0,
            auth-attempts: u0,
            backup-codes: (list u0 u0 u0 u0 u0),
            device-signatures: (list 0x000000 0x000000 0x000000),
        })
        (ok true)
    )
)

(define-public (initiate-auth)
    (let (
            (user tx-sender)
            (auth-code burn-block-height) ;; Using block height as seed (simplified)
            (expiry-height (+ burn-block-height (var-get code-validity-blocks)))
        )
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (map-set auth-sessions user {
            code: auth-code,
            expiry: expiry-height,
            verified: false,
        })
        (ok auth-code)
    )
)

(define-public (verify-auth-code (submitted-code uint))
    (let ((user tx-sender))
        (try! (increment-auth-attempts user))
        (try! (validate-auth-code user submitted-code))
        (map-set auth-sessions user
            (merge (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED) { verified: true })
        )
        (try! (reset-auth-attempts user))
        (ok true)
    )
)

(define-public (add-backup-code (code uint))
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
        )
        (map-set user-profiles user
            (merge profile { backup-codes: (unwrap-panic (as-max-len? (append (get backup-codes profile) code) u5)) })
        )
        (ok true)
    )
)

(define-public (add-device-signature (signature (buff 65)))
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
        )
        (map-set user-profiles user
            (merge profile { device-signatures: (unwrap-panic (as-max-len? (append (get device-signatures profile) signature) u3)) })
        )
        (ok true)
    )
)

;; Read-only Functions
(define-read-only (get-user-profile (user principal))
    (ok (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
)

(define-read-only (is-auth-verified (user principal))
    (ok (get verified (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED)))
)

;; Admin Functions
(define-public (update-max-attempts (new-max uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set max-attempts new-max)
        (ok true)
    )
)
(define-constant ERR_INVALID_TOTP (err u200))
(define-constant ERR_TOTP_WINDOW_EXPIRED (err u201))
(define-constant ERR_SECRET_NOT_SET (err u202))

(define-data-var totp-window-seconds uint u30)
(define-data-var totp-tolerance uint u1)

(define-map user-totp-secrets
    principal
    {
        secret-hash: (buff 32),
        last-used-timestamp: uint,
        enabled: bool,
    }
)

(define-private (get-current-time-window)
    (/ burn-block-height (var-get totp-window-seconds))
)

(define-private (hash-totp-input
        (secret-hash (buff 32))
        (time-window uint)
    )
    (sha256 secret-hash)
)

(define-private (generate-totp-code
        (secret-hash (buff 32))
        (time-window uint)
    )
    (let ((hash-result (hash-totp-input secret-hash time-window)))
        (mod (+ (len hash-result) time-window) u1000000)
    )
)

(define-private (validate-totp-code
        (user principal)
        (submitted-code uint)
    )
    (let (
            (totp-data (unwrap! (map-get? user-totp-secrets user) ERR_SECRET_NOT_SET))
            (current-window (get-current-time-window))
            (secret-hash (get secret-hash totp-data))
            (tolerance (var-get totp-tolerance))
        )
        (asserts! (get enabled totp-data) ERR_SECRET_NOT_SET)
        (asserts! (> current-window (get last-used-timestamp totp-data))
            ERR_TOTP_WINDOW_EXPIRED
        )
        (let ((valid-codes (list
                (generate-totp-code secret-hash (- current-window tolerance))
                (generate-totp-code secret-hash current-window)
                (generate-totp-code secret-hash (+ current-window tolerance))
            )))
            (asserts! (is-some (index-of valid-codes submitted-code))
                ERR_INVALID_TOTP
            )
            (map-set user-totp-secrets user
                (merge totp-data { last-used-timestamp: current-window })
            )
            (ok true)
        )
    )
)

(define-public (setup-totp (secret-hash (buff 32)))
    (let ((user tx-sender))
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (map-set user-totp-secrets user {
            secret-hash: secret-hash,
            last-used-timestamp: u0,
            enabled: true,
        })
        (ok true)
    )
)

(define-public (verify-totp-auth (totp-code uint))
    (let ((user tx-sender))
        (try! (validate-totp-code user totp-code))
        (map-set auth-sessions user
            (merge (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED) { verified: true })
        )
        (try! (reset-auth-attempts user))
        (ok true)
    )
)

(define-public (disable-totp)
    (let (
            (user tx-sender)
            (totp-data (unwrap! (map-get? user-totp-secrets user) ERR_SECRET_NOT_SET))
        )
        (map-set user-totp-secrets user (merge totp-data { enabled: false }))
        (ok true)
    )
)

(define-read-only (is-totp-enabled (user principal))
    (match (map-get? user-totp-secrets user)
        totp-data (ok (get enabled totp-data))
        (ok false)
    )
)

(define-public (update-totp-window (new-window uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set totp-window-seconds new-window)
        (ok true)
    )
)
(define-constant ERR_INSUFFICIENT_GUARDIANS (err u300))
(define-constant ERR_GUARDIAN_ALREADY_EXISTS (err u301))
(define-constant ERR_NOT_GUARDIAN (err u302))
(define-constant ERR_RECOVERY_NOT_INITIATED (err u303))
(define-constant ERR_RECOVERY_EXPIRED (err u304))
(define-constant ERR_ALREADY_VOTED (err u305))

(define-data-var min-guardians uint u3)
(define-data-var recovery-period-blocks uint u1008)

(define-map user-guardians
    {
        user: principal,
        guardian: principal,
    }
    {
        approved: bool,
        added-at: uint,
    }
)

(define-map guardian-count
    principal
    uint
)

(define-map recovery-requests
    principal
    {
        new-owner: principal,
        initiated-at: uint,
        votes: uint,
        executed: bool,
        required-votes: uint,
    }
)

(define-map recovery-votes
    {
        user: principal,
        guardian: principal,
    }
    bool
)

(define-private (is-guardian
        (user principal)
        (guardian principal)
    )
    (match (map-get? user-guardians {
        user: user,
        guardian: guardian,
    })
        guardian-data (get approved guardian-data)
        false
    )
)

(define-private (get-guardian-count (user principal))
    (default-to u0 (map-get? guardian-count user))
)

(define-private (increment-guardian-count (user principal))
    (map-set guardian-count user (+ (get-guardian-count user) u1))
)

(define-private (decrement-guardian-count (user principal))
    (map-set guardian-count user (- (get-guardian-count user) u1))
)

(define-public (add-guardian (guardian principal))
    (let ((user tx-sender))
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (asserts!
            (is-none (map-get? user-guardians {
                user: user,
                guardian: guardian,
            }))
            ERR_GUARDIAN_ALREADY_EXISTS
        )
        (map-set user-guardians {
            user: user,
            guardian: guardian,
        } {
            approved: true,
            added-at: burn-block-height,
        })
        (increment-guardian-count user)
        (ok true)
    )
)

(define-public (remove-guardian (guardian principal))
    (let ((user tx-sender))
        (asserts! (is-guardian user guardian) ERR_NOT_GUARDIAN)
        (map-delete user-guardians {
            user: user,
            guardian: guardian,
        })
        (decrement-guardian-count user)
        (ok true)
    )
)

(define-public (initiate-recovery
        (user principal)
        (new-owner principal)
    )
    (let (
            (guardian tx-sender)
            (total-guardians (get-guardian-count user))
            (required-votes (/ (+ total-guardians u1) u2))
        )
        (asserts! (is-guardian user guardian) ERR_NOT_GUARDIAN)
        (asserts! (>= total-guardians (var-get min-guardians))
            ERR_INSUFFICIENT_GUARDIANS
        )
        (map-set recovery-requests user {
            new-owner: new-owner,
            initiated-at: burn-block-height,
            votes: u1,
            executed: false,
            required-votes: required-votes,
        })
        (map-set recovery-votes {
            user: user,
            guardian: guardian,
        }
            true
        )
        (ok true)
    )
)

(define-public (vote-recovery (user principal))
    (let (
            (guardian tx-sender)
            (recovery (unwrap! (map-get? recovery-requests user) ERR_RECOVERY_NOT_INITIATED))
            (expiry (+ (get initiated-at recovery) (var-get recovery-period-blocks)))
        )
        (asserts! (is-guardian user guardian) ERR_NOT_GUARDIAN)
        (asserts! (<= burn-block-height expiry) ERR_RECOVERY_EXPIRED)
        (asserts! (not (get executed recovery)) ERR_RECOVERY_NOT_INITIATED)
        (asserts!
            (is-none (map-get? recovery-votes {
                user: user,
                guardian: guardian,
            }))
            ERR_ALREADY_VOTED
        )
        (let ((new-votes (+ (get votes recovery) u1)))
            (map-set recovery-requests user (merge recovery { votes: new-votes }))
            (map-set recovery-votes {
                user: user,
                guardian: guardian,
            }
                true
            )
            (ok true)
        )
    )
)

(define-public (execute-recovery (user principal))
    (let (
            (recovery (unwrap! (map-get? recovery-requests user) ERR_RECOVERY_NOT_INITIATED))
            (expiry (+ (get initiated-at recovery) (var-get recovery-period-blocks)))
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
        )
        (asserts! (<= burn-block-height expiry) ERR_RECOVERY_EXPIRED)
        (asserts! (not (get executed recovery)) ERR_RECOVERY_NOT_INITIATED)
        (asserts! (>= (get votes recovery) (get required-votes recovery))
            ERR_INSUFFICIENT_GUARDIANS
        )
        (map-set user-profiles (get new-owner recovery) profile)
        (map-delete user-profiles user)
        (map-set recovery-requests user (merge recovery { executed: true }))
        (ok true)
    )
)

(define-read-only (get-recovery-status (user principal))
    (ok (map-get? recovery-requests user))
)

(define-read-only (get-user-guardians (user principal))
    (ok (get-guardian-count user))
)

(define-public (update-min-guardians (new-min uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set min-guardians new-min)
        (ok true)
    )
)

(define-public (update-recovery-period (new-period uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set recovery-period-blocks new-period)
        (ok true)
    )
)

(define-constant ERR_SESSION_EXPIRED (err u400))
(define-constant ERR_SESSION_NOT_FOUND (err u401))
(define-constant ERR_SESSION_REVOKED (err u402))

(define-data-var global-session-timeout uint u288)
(define-data-var next-session-id uint u1)

(define-map active-sessions
    uint
    {
        user: principal,
        created-at: uint,
        last-activity: uint,
        expires-at: uint,
        device-fingerprint: (buff 32),
        revoked: bool,
    }
)

(define-map user-session-ids
    principal
    (list 10 uint)
)

(define-private (generate-session-id)
    (let ((current-id (var-get next-session-id)))
        (var-set next-session-id (+ current-id u1))
        current-id
    )
)

(define-private (is-session-valid (session-id uint))
    (match (map-get? active-sessions session-id)
        session-data (and
            (not (get revoked session-data))
            (<= burn-block-height (get expires-at session-data))
        )
        false
    )
)

(define-private (cleanup-expired-sessions (user principal))
    (let ((session-ids (default-to (list) (map-get? user-session-ids user))))
        (map-set user-session-ids user (filter is-session-valid session-ids))
        true
    )
)

(define-public (create-session (device-fingerprint (buff 32)))
    (let (
            (user tx-sender)
            (session-id (generate-session-id))
            (current-height burn-block-height)
            (expiry-height (+ current-height (var-get global-session-timeout)))
            (existing-sessions (default-to (list) (map-get? user-session-ids user)))
        )
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (cleanup-expired-sessions user)
        (map-set active-sessions session-id {
            user: user,
            created-at: current-height,
            last-activity: current-height,
            expires-at: expiry-height,
            device-fingerprint: device-fingerprint,
            revoked: false,
        })
        (map-set user-session-ids user
            (unwrap-panic (as-max-len? (append existing-sessions session-id) u10))
        )
        (ok session-id)
    )
)

(define-public (extend-session (session-id uint))
    (let (
            (user tx-sender)
            (session-data (unwrap! (map-get? active-sessions session-id) ERR_SESSION_NOT_FOUND))
            (current-height burn-block-height)
            (new-expiry (+ current-height (var-get global-session-timeout)))
        )
        (asserts! (is-eq (get user session-data) user) ERR_UNAUTHORIZED)
        (asserts! (not (get revoked session-data)) ERR_SESSION_REVOKED)
        (asserts! (<= current-height (get expires-at session-data))
            ERR_SESSION_EXPIRED
        )
        (map-set active-sessions session-id
            (merge session-data {
                last-activity: current-height,
                expires-at: new-expiry,
            })
        )
        (ok true)
    )
)

(define-public (revoke-session (session-id uint))
    (let (
            (user tx-sender)
            (session-data (unwrap! (map-get? active-sessions session-id) ERR_SESSION_NOT_FOUND))
        )
        (asserts! (is-eq (get user session-data) user) ERR_UNAUTHORIZED)
        (map-set active-sessions session-id
            (merge session-data { revoked: true })
        )
        (ok true)
    )
)

(define-public (revoke-all-sessions)
    (let (
            (user tx-sender)
            (session-ids (default-to (list) (map-get? user-session-ids user)))
        )
        (map revoke-user-session session-ids)
        (map-set user-session-ids user (list))
        (ok true)
    )
)

(define-private (revoke-user-session (session-id uint))
    (match (map-get? active-sessions session-id)
        session-data (map-set active-sessions session-id
            (merge session-data { revoked: true })
        )
        false
    )
)

(define-public (emergency-revoke-all-sessions (target-user principal))
    (let ((session-ids (default-to (list) (map-get? user-session-ids target-user))))
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (map revoke-user-session session-ids)
        (map-set user-session-ids target-user (list))
        (ok true)
    )
)

(define-read-only (get-session-info (session-id uint))
    (ok (map-get? active-sessions session-id))
)

(define-read-only (get-user-active-sessions (user principal))
    (let ((session-ids (default-to (list) (map-get? user-session-ids user))))
        (ok (filter is-session-valid session-ids))
    )
)

(define-read-only (is-session-active (session-id uint))
    (ok (is-session-valid session-id))
)

(define-public (update-session-timeout (new-timeout uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set global-session-timeout new-timeout)
        (ok true)
    )
)

(define-constant ERR_HIGH_RISK_AUTH (err u500))
(define-constant ERR_RISK_THRESHOLD_EXCEEDED (err u501))
(define-constant ERR_INSUFFICIENT_AUTH_FACTORS (err u502))

(define-data-var base-risk-threshold uint u50)
(define-data-var high-risk-threshold uint u80)
(define-data-var next-event-id uint u1)

(define-map user-risk-profiles
    principal
    {
        last-auth-block: uint,
        typical-auth-interval: uint,
        device-change-count: uint,
        failed-attempt-streak: uint,
        current-risk-score: uint,
        last-risk-update: uint,
        baseline-established: bool,
    }
)

(define-map risk-events
    {
        user: principal,
        event-id: uint,
    }
    {
        event-type: (string-ascii 20),
        risk-weight: uint,
        block-height: uint,
        decay-rate: uint,
    }
)

(define-private (get-next-event-id)
    (let ((current-id (var-get next-event-id)))
        (var-set next-event-id (+ current-id u1))
        current-id
    )
)

(define-private (calculate-time-anomaly-risk
        (user principal)
        (current-block uint)
    )
    (match (map-get? user-risk-profiles user)
        profile (let (
                (last-auth (get last-auth-block profile))
                (typical-interval (get typical-auth-interval profile))
                (time-diff (- current-block last-auth))
            )
            (if (and (> typical-interval u0) (get baseline-established profile))
                (if (or (> time-diff (* typical-interval u3)) (< time-diff (/ typical-interval u3)))
                    u25
                    u0
                )
                u0
            )
        )
        u0
    )
)

(define-private (calculate-device-risk (user principal))
    (match (map-get? user-risk-profiles user)
        profile (let ((device-changes (get device-change-count profile)))
            (if (>= device-changes u3)
                u20
                (* device-changes u5)
            )
        )
        u0
    )
)

(define-private (calculate-failure-streak-risk (user principal))
    (match (map-get? user-risk-profiles user)
        profile (let ((streak (get failed-attempt-streak profile)))
            (if (>= streak u3)
                u30
                (* streak u10)
            )
        )
        u0
    )
)

(define-private (calculate-aggregate-risk-score (user principal))
    (let (
            (time-risk (calculate-time-anomaly-risk user burn-block-height))
            (device-risk (calculate-device-risk user))
            (failure-risk (calculate-failure-streak-risk user))
            (base-risk u10)
            (total-risk (+ base-risk time-risk device-risk failure-risk))
        )
        (if (> total-risk u100)
            u100
            total-risk
        )
    )
)

(define-private (record-risk-event
        (user principal)
        (event-type (string-ascii 20))
        (risk-weight uint)
    )
    (let ((event-id (get-next-event-id)))
        (map-set risk-events {
            user: user,
            event-id: event-id,
        } {
            event-type: event-type,
            risk-weight: risk-weight,
            block-height: burn-block-height,
            decay-rate: u10,
        })
        event-id
    )
)

(define-private (update-risk-profile-baseline (user principal))
    (match (map-get? user-risk-profiles user)
        profile (let (
                (current-block burn-block-height)
                (last-block (get last-auth-block profile))
                (current-interval (- current-block last-block))
                (existing-interval (get typical-auth-interval profile))
                (new-interval (if (> existing-interval u0)
                    (/ (+ existing-interval current-interval) u2)
                    current-interval
                ))
            )
            (map-set user-risk-profiles user
                (merge profile {
                    last-auth-block: current-block,
                    typical-auth-interval: new-interval,
                    baseline-established: true,
                    last-risk-update: current-block,
                })
            )
            true
        )
        false
    )
)

(define-public (initialize-risk-profile)
    (let ((user tx-sender))
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (map-set user-risk-profiles user {
            last-auth-block: burn-block-height,
            typical-auth-interval: u0,
            device-change-count: u0,
            failed-attempt-streak: u0,
            current-risk-score: u10,
            last-risk-update: burn-block-height,
            baseline-established: false,
        })
        (ok true)
    )
)

(define-public (perform-risk-assessment)
    (let (
            (user tx-sender)
            (risk-score (calculate-aggregate-risk-score user))
            (profile (unwrap! (map-get? user-risk-profiles user) ERR_NOT_REGISTERED))
        )
        (map-set user-risk-profiles user
            (merge profile {
                current-risk-score: risk-score,
                last-risk-update: burn-block-height,
            })
        )
        (update-risk-profile-baseline user)
        (ok risk-score)
    )
)

(define-public (record-authentication-event (device-changed bool))
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-risk-profiles user) ERR_NOT_REGISTERED))
            (current-risk (get current-risk-score profile))
        )
        (if device-changed
            (begin
                (record-risk-event user "device-change" u15)
                (map-set user-risk-profiles user
                    (merge profile {
                        device-change-count: (+ (get device-change-count profile) u1),
                        failed-attempt-streak: u0,
                    })
                )
            )
            (map-set user-risk-profiles user
                (merge profile { failed-attempt-streak: u0 })
            )
        )
        (update-risk-profile-baseline user)
        (ok true)
    )
)

(define-public (record-failed-authentication)
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-risk-profiles user) ERR_NOT_REGISTERED))
            (new-streak (+ (get failed-attempt-streak profile) u1))
        )
        (record-risk-event user "failed-auth" u20)
        (map-set user-risk-profiles user
            (merge profile { failed-attempt-streak: new-streak })
        )
        (ok true)
    )
)

(define-public (validate-risk-based-auth (required-factors uint))
    (let (
            (user tx-sender)
            (risk-score (calculate-aggregate-risk-score user))
            (base-threshold (var-get base-risk-threshold))
            (high-threshold (var-get high-risk-threshold))
        )
        (asserts! (is-some (map-get? user-risk-profiles user)) ERR_NOT_REGISTERED)
        (if (>= risk-score high-threshold)
            (begin
                (asserts! (>= required-factors u3) ERR_INSUFFICIENT_AUTH_FACTORS)
                (record-risk-event user "high-risk-auth" u10)
                (ok "high-risk")
            )
            (if (>= risk-score base-threshold)
                (begin
                    (asserts! (>= required-factors u2)
                        ERR_INSUFFICIENT_AUTH_FACTORS
                    )
                    (ok "medium-risk")
                )
                (ok "low-risk")
            )
        )
    )
)

(define-public (reset-risk-profile)
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-risk-profiles user) ERR_NOT_REGISTERED))
        )
        (map-set user-risk-profiles user
            (merge profile {
                device-change-count: u0,
                failed-attempt-streak: u0,
                current-risk-score: u10,
            })
        )
        (ok true)
    )
)

(define-read-only (get-user-risk-score (user principal))
    (match (map-get? user-risk-profiles user)
        profile (ok (get current-risk-score profile))
        ERR_NOT_REGISTERED
    )
)

(define-read-only (get-risk-profile (user principal))
    (ok (map-get? user-risk-profiles user))
)

(define-read-only (get-risk-level-recommendation (user principal))
    (match (map-get? user-risk-profiles user)
        profile (let ((risk-score (get current-risk-score profile)))
            (if (>= risk-score (var-get high-risk-threshold))
                (ok "require-3fa")
                (if (>= risk-score (var-get base-risk-threshold))
                    (ok "require-2fa")
                    (ok "standard-auth")
                )
            )
        )
        ERR_NOT_REGISTERED
    )
)

(define-public (update-risk-thresholds
        (base-threshold uint)
        (high-threshold uint)
    )
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (< base-threshold high-threshold) ERR_INVALID_CODE)
        (var-set base-risk-threshold base-threshold)
        (var-set high-risk-threshold high-threshold)
        (ok true)
    )
)

(define-constant ERR_RATE_LIMITED (err u600))
(define-constant ERR_ACCOUNT_LOCKED (err u601))
(define-constant ERR_COOLDOWN_ACTIVE (err u602))

(define-data-var rate-limit-window uint u144)
(define-data-var max-attempts-per-window uint u5)
(define-data-var base-lockout-duration uint u72)
(define-data-var permanent-lockout-threshold uint u10)

(define-map rate-limit-tracking
    principal
    {
        attempts-in-window: uint,
        window-start-block: uint,
        consecutive-violations: uint,
        current-lockout-end: uint,
        total-violations: uint,
        permanently-locked: bool,
    }
)

(define-map attempt-history
    {
        user: principal,
        attempt-number: uint,
    }
    {
        block-height: uint,
        success: bool,
        violation-triggered: bool,
    }
)

(define-private (is-within-current-window
        (window-start uint)
        (current-block uint)
        (window-size uint)
    )
    (< (- current-block window-start) window-size)
)

(define-private (calculate-lockout-duration (violation-count uint))
    (let ((base-duration (var-get base-lockout-duration)))
        (if (is-eq violation-count u0)
            u0
            (if (is-eq violation-count u1)
                base-duration
                (if (is-eq violation-count u2)
                    (* base-duration u2)
                    (if (is-eq violation-count u3)
                        (* base-duration u4)
                        (* base-duration u8)
                    )
                )
            )
        )
    )
)

(define-private (reset-rate-limit-window (user principal))
    (let ((tracking (unwrap! (map-get? rate-limit-tracking user) false)))
        (map-set rate-limit-tracking user
            (merge tracking {
                attempts-in-window: u0,
                window-start-block: burn-block-height,
            })
        )
        true
    )
)

(define-private (increment-attempt-counter (user principal))
    (match (map-get? rate-limit-tracking user)
        tracking (let (
                (current-block burn-block-height)
                (window-size (var-get rate-limit-window))
                (in-current-window (is-within-current-window (get window-start-block tracking)
                    current-block window-size
                ))
            )
            (if in-current-window
                (map-set rate-limit-tracking user
                    (merge tracking { attempts-in-window: (+ (get attempts-in-window tracking) u1) })
                )
                (begin
                    (map-set rate-limit-tracking user
                        (merge tracking {
                            attempts-in-window: u1,
                            window-start-block: current-block,
                        })
                    )
                    true
                )
            )
            true
        )
        false
    )
)

(define-public (initialize-rate-limiting)
    (let ((user tx-sender))
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (map-set rate-limit-tracking user {
            attempts-in-window: u0,
            window-start-block: burn-block-height,
            consecutive-violations: u0,
            current-lockout-end: u0,
            total-violations: u0,
            permanently-locked: false,
        })
        (ok true)
    )
)

(define-public (check-rate-limit)
    (let (
            (user tx-sender)
            (tracking (unwrap! (map-get? rate-limit-tracking user) ERR_NOT_REGISTERED))
            (current-block burn-block-height)
            (max-attempts-window (var-get max-attempts-per-window))
            (window-size (var-get rate-limit-window))
        )
        (asserts! (not (get permanently-locked tracking)) ERR_ACCOUNT_LOCKED)
        (asserts! (>= current-block (get current-lockout-end tracking))
            ERR_COOLDOWN_ACTIVE
        )
        (let (
                (in-current-window (is-within-current-window (get window-start-block tracking)
                    current-block window-size
                ))
                (attempts (if in-current-window
                    (get attempts-in-window tracking)
                    u0
                ))
            )
            (if (>= attempts max-attempts-window)
                (let (
                        (new-violations (+ (get consecutive-violations tracking) u1))
                        (total-viols (+ (get total-violations tracking) u1))
                        (lockout-duration (calculate-lockout-duration new-violations))
                        (lockout-end (+ current-block lockout-duration))
                        (should-perm-lock (>= total-viols (var-get permanent-lockout-threshold)))
                    )
                    (map-set rate-limit-tracking user
                        (merge tracking {
                            consecutive-violations: new-violations,
                            current-lockout-end: lockout-end,
                            total-violations: total-viols,
                            permanently-locked: should-perm-lock,
                            attempts-in-window: u0,
                            window-start-block: current-block,
                        })
                    )
                    ERR_RATE_LIMITED
                )
                (begin
                    (increment-attempt-counter user)
                    (ok true)
                )
            )
        )
    )
)

(define-public (record-successful-auth-attempt)
    (let (
            (user tx-sender)
            (tracking (unwrap! (map-get? rate-limit-tracking user) ERR_NOT_REGISTERED))
        )
        (map-set rate-limit-tracking user
            (merge tracking { consecutive-violations: u0 })
        )
        (ok true)
    )
)

(define-public (reset-user-rate-limits)
    (let (
            (user tx-sender)
            (tracking (unwrap! (map-get? rate-limit-tracking user) ERR_NOT_REGISTERED))
        )
        (asserts!
            (>= burn-block-height
                (+ (get current-lockout-end tracking) (var-get rate-limit-window))
            )
            ERR_COOLDOWN_ACTIVE
        )
        (map-set rate-limit-tracking user
            (merge tracking {
                attempts-in-window: u0,
                window-start-block: burn-block-height,
                consecutive-violations: u0,
                current-lockout-end: u0,
            })
        )
        (ok true)
    )
)

(define-public (admin-unlock-account (target-user principal))
    (let ((tracking (unwrap! (map-get? rate-limit-tracking target-user) ERR_NOT_REGISTERED)))
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (map-set rate-limit-tracking target-user
            (merge tracking {
                permanently-locked: false,
                current-lockout-end: u0,
                consecutive-violations: u0,
                attempts-in-window: u0,
                window-start-block: burn-block-height,
            })
        )
        (ok true)
    )
)

(define-public (emergency-lock-account (target-user principal))
    (let ((tracking (unwrap! (map-get? rate-limit-tracking target-user) ERR_NOT_REGISTERED)))
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (map-set rate-limit-tracking target-user
            (merge tracking {
                permanently-locked: true,
                current-lockout-end: u999999999,
            })
        )
        (ok true)
    )
)

(define-read-only (get-rate-limit-status (user principal))
    (match (map-get? rate-limit-tracking user)
        tracking (let (
                (current-block burn-block-height)
                (window-size (var-get rate-limit-window))
                (in-window (is-within-current-window (get window-start-block tracking)
                    current-block window-size
                ))
                (attempts (if in-window
                    (get attempts-in-window tracking)
                    u0
                ))
                (is-locked (or
                    (get permanently-locked tracking)
                    (< current-block (get current-lockout-end tracking))
                ))
            )
            (ok {
                attempts-remaining: (- (var-get max-attempts-per-window) attempts),
                is-locked: is-locked,
                lockout-ends-at: (get current-lockout-end tracking),
                consecutive-violations: (get consecutive-violations tracking),
                total-violations: (get total-violations tracking),
            })
        )
        ERR_NOT_REGISTERED
    )
)

(define-read-only (get-time-until-unlock (user principal))
    (match (map-get? rate-limit-tracking user)
        tracking (let (
                (current-block burn-block-height)
                (lockout-end (get current-lockout-end tracking))
            )
            (if (>= current-block lockout-end)
                (ok u0)
                (ok (- lockout-end current-block))
            )
        )
        ERR_NOT_REGISTERED
    )
)

(define-read-only (is-account-locked (user principal))
    (match (map-get? rate-limit-tracking user)
        tracking (ok (or
            (get permanently-locked tracking)
            (< burn-block-height (get current-lockout-end tracking))
        ))
        (ok false)
    )
)

(define-public (update-rate-limit-config
        (window uint)
        (max-attempts-config uint)
        (base-lockout uint)
        (perm-threshold uint)
    )
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (> max-attempts-config u0) ERR_INVALID_CODE)
        (var-set rate-limit-window window)
        (var-set max-attempts-per-window max-attempts-config)
        (var-set base-lockout-duration base-lockout)
        (var-set permanent-lockout-threshold perm-threshold)
        (ok true)
    )
)

(define-read-only (get-user-security-overview (user principal))
    (let (
            (profile-opt (map-get? user-profiles user))
            (registered (is-some profile-opt))
            (auth-session-opt (map-get? auth-sessions user))
            (auth-verified (match auth-session-opt
                session (get verified session)
                false
            ))
            (totp-data-opt (map-get? user-totp-secrets user))
            (totp-enabled (match totp-data-opt
                totp (get enabled totp)
                false
            ))
            (risk-profile-opt (map-get? user-risk-profiles user))
            (risk-score (match risk-profile-opt
                profile (get current-risk-score profile)
                u0
            ))
            (high-threshold (var-get high-risk-threshold))
            (base-threshold (var-get base-risk-threshold))
            (risk-level (if (>= risk-score high-threshold)
                "require-3fa"
                (if (>= risk-score base-threshold)
                    "require-2fa"
                    "standard-auth"
                )
            ))
            (rate-tracking-opt (map-get? rate-limit-tracking user))
            (is-locked (match rate-tracking-opt
                tracking (or
                    (get permanently-locked tracking)
                    (< burn-block-height (get current-lockout-end tracking))
                )
                false
            ))
            (guardian-count-val (default-to u0 (map-get? guardian-count user)))
            (session-ids (default-to (list) (map-get? user-session-ids user)))
            (active-session-ids (filter is-session-valid session-ids))
            (active-session-count (len active-session-ids))
        )
        (ok {
            registered: registered,
            auth-verified: auth-verified,
            totp-enabled: totp-enabled,
            risk-score: risk-score,
            risk-level: risk-level,
            is-locked: is-locked,
            guardians: guardian-count-val,
            active-sessions: active-session-count,
        })
    )
)
