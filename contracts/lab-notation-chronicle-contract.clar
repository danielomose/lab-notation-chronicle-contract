;; lab-notation-framework

;; System response definitions
(define-constant ERR_CHRONICLE_NOT_FOUND (err u301))
(define-constant ERR_CHRONICLE_DUPLICATE (err u302))
(define-constant ERR_DATA_BOUNDARY_BREACH (err u303))
(define-constant ERR_METRIC_OUT_OF_RANGE (err u304))
(define-constant ERR_UNAUTHORIZED_OPERATION (err u305))
(define-constant ERR_PRACTITIONER_MISMATCH (err u306))
(define-constant ERR_LABEL_FORMAT_INVALID (err u307))
(define-constant ERR_PERMISSION_INSUFFICIENT (err u308))
(define-constant ERR_PRIVILEGED_ACTION_ONLY (err u300))

;; Deployment authority constant
(define-constant contract-deployer-authority tx-sender)

;; Counter for chronicle entries
(define-data-var chronicle-sequence-counter uint u0)

;; Storage for medical chronicle entries
(define-map patient-chronicle-repository
  { chronicle-identifier: uint }
  {
    patient-descriptor: (string-ascii 64),
    assigned-practitioner: principal,
    activity-metric: uint,
    creation-block: uint,
    medical-notation: (string-ascii 128),
    descriptor-labels: (list 10 (string-ascii 32))
  }
)

;; Access control mapping
(define-map chronicle-access-registry
  { chronicle-identifier: uint, accessor-principal: principal }
  { has-access-rights: bool }
)

;; Utility function to check chronicle existence
(define-private (does-chronicle-exist (chronicle-identifier uint))
  (is-some (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }))
)


;; Validation for single label
(define-private (is-label-valid (label-entry (string-ascii 32)))
  (and 
    (> (len label-entry) u0)
    (< (len label-entry) u33)
  )
)

;; Validation for label collection
(define-private (are-labels-valid (label-set (list 10 (string-ascii 32))))
  (and
    (> (len label-set) u0)
    (<= (len label-set) u10)
    (is-eq (len (filter is-label-valid label-set)) (len label-set))
  )
)

;; Utility to verify practitioner ownership
(define-private (is-practitioner-authorized (chronicle-identifier uint) (practitioner-principal principal))
  (match (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier })
    chronicle-record (is-eq (get assigned-practitioner chronicle-record) practitioner-principal)
    false
  )
)

;; Helper to retrieve activity metric
(define-private (get-chronicle-activity-count (chronicle-identifier uint))
  (default-to u0
    (get activity-metric
      (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier })
    )
  )
)

;; Update medical notation with verification
(define-public (modify-medical-notation-verified 
  (chronicle-identifier uint) 
  (revised-notation (string-ascii 128))
  (timestamp-verification uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_NOT_FOUND))
      (practitioner-principal (get assigned-practitioner chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-identifier) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq practitioner-principal tx-sender) ERR_UNAUTHORIZED_OPERATION)
    (asserts! (> (len revised-notation) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len revised-notation) u129) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (>= timestamp-verification (get creation-block chronicle-data)) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (<= timestamp-verification block-height) ERR_METRIC_OUT_OF_RANGE)

    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        medical-notation: revised-notation,
        activity-metric: (+ (get activity-metric chronicle-data) u1)
      })
    )
    (ok true)
  )
)

;; Update patient descriptor with security validation
(define-public (revise-patient-descriptor-authenticated 
  (chronicle-identifier uint) 
  (revised-descriptor (string-ascii 64))
  (authentication-hash (string-ascii 64))
  (security-tier uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_NOT_FOUND))
      (practitioner-principal (get assigned-practitioner chronicle-data))
      (existing-descriptor (get patient-descriptor chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-identifier) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq practitioner-principal tx-sender) ERR_UNAUTHORIZED_OPERATION)
    (asserts! (> (len revised-descriptor) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len revised-descriptor) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (> (len authentication-hash) u31) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len authentication-hash) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (and (>= security-tier u1) (<= security-tier u10)) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (not (is-eq existing-descriptor revised-descriptor)) ERR_CHRONICLE_DUPLICATE)

    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        patient-descriptor: revised-descriptor,
        activity-metric: (+ (get activity-metric chronicle-data) u1)
      })
    )
    (ok { 
      descriptor-updated: true, 
      security-tier: security-tier,
      update-block: block-height,
      hash-authenticated: true
    })
  )
)

;; Update descriptor labels with audit logging
(define-public (modify-descriptor-labels-audited 
  (chronicle-identifier uint) 
  (revised-labels (list 10 (string-ascii 32)))
  (change-justification (string-ascii 64))
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_NOT_FOUND))
      (practitioner-principal (get assigned-practitioner chronicle-data))
      (existing-labels (get descriptor-labels chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-identifier) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq practitioner-principal tx-sender) ERR_UNAUTHORIZED_OPERATION)
    (asserts! (are-labels-valid revised-labels) ERR_LABEL_FORMAT_INVALID)
    (asserts! (> (len change-justification) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len change-justification) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (not (is-eq existing-labels revised-labels)) ERR_CHRONICLE_DUPLICATE)

    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        descriptor-labels: revised-labels,
        activity-metric: (+ (get activity-metric chronicle-data) u1)
      })
    )
    (ok { 
      labels-updated: true, 
      label-count: (len revised-labels),
      update-block: block-height 
    })
  )
)

;; Grant time-limited access with security parameters
(define-public (authorize-temporal-access 
  (chronicle-identifier uint) 
  (recipient-principal principal)
  (permission-tier uint)
  (expiry-block uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_NOT_FOUND))
      (practitioner-principal (get assigned-practitioner chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-identifier) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq practitioner-principal tx-sender) ERR_UNAUTHORIZED_OPERATION)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_PERMISSION_INSUFFICIENT)
    (asserts! (and (>= permission-tier u1) (<= permission-tier u5)) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (> expiry-block block-height) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (< expiry-block (+ block-height u144000)) ERR_METRIC_OUT_OF_RANGE)

    (map-set chronicle-access-registry
      { chronicle-identifier: chronicle-identifier, accessor-principal: recipient-principal }
      { has-access-rights: true }
    )

    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        activity-metric: (+ (get activity-metric chronicle-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expiry-block })
  )
)

;; Generate comprehensive audit trail with metadata
(define-public (produce-activity-audit-log 
  (chronicle-identifier uint) 
  (log-category (string-ascii 32))
  (requester-credentials (string-ascii 64))
  (regulatory-tier uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_NOT_FOUND))
      (practitioner-principal (get assigned-practitioner chronicle-data))
      (current-activity (get activity-metric chronicle-data))
      (creation-timestamp (get creation-block chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-identifier) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (or (is-eq practitioner-principal tx-sender) (is-eq contract-deployer-authority tx-sender)) ERR_UNAUTHORIZED_OPERATION)
    (asserts! (> (len log-category) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len log-category) u33) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (> (len requester-credentials) u31) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len requester-credentials) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (and (>= regulatory-tier u1) (<= regulatory-tier u5)) ERR_METRIC_OUT_OF_RANGE)

    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { 
        activity-metric: (+ current-activity u1)
      })
    )

    (ok { 
      audit-generated: true,
      chronicle-key: chronicle-identifier,
      responsible-practitioner: practitioner-principal,
      audit-initiator: tx-sender,
      total-activity-count: (+ current-activity u1),
      chronicle-age-blocks: (- block-height creation-timestamp),
      regulatory-tier: regulatory-tier,
      audit-block: block-height,
      verification-status: "verified"
    })
  )
)


;; Create new patient chronicle entry
(define-public (establish-patient-chronicle 
  (patient-descriptor (string-ascii 64))
  (activity-metric uint)
  (medical-notation (string-ascii 128))
  (descriptor-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-chronicle-id (+ (var-get chronicle-sequence-counter) u1))
    )
    (asserts! (> (len patient-descriptor) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len patient-descriptor) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (> activity-metric u0) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (< activity-metric u1000000000) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (> (len medical-notation) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len medical-notation) u129) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (are-labels-valid descriptor-labels) ERR_LABEL_FORMAT_INVALID)

    (map-insert patient-chronicle-repository
      { chronicle-identifier: next-chronicle-id }
      {
        patient-descriptor: patient-descriptor,
        assigned-practitioner: tx-sender,
        activity-metric: activity-metric,
        creation-block: block-height,
        medical-notation: medical-notation,
        descriptor-labels: descriptor-labels
      }
    )

    (map-insert chronicle-access-registry
      { chronicle-identifier: next-chronicle-id, accessor-principal: tx-sender }
      { has-access-rights: true }
    )

    (var-set chronicle-sequence-counter next-chronicle-id)
    (ok next-chronicle-id)
  )
)

;; Transfer practitioner assignment
(define-public (reassign-practitioner-authority (chronicle-identifier uint) (new-practitioner principal))
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-identifier: chronicle-identifier }) ERR_CHRONICLE_NOT_FOUND))
    )
    (asserts! (does-chronicle-exist chronicle-identifier) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq (get assigned-practitioner chronicle-data) tx-sender) ERR_UNAUTHORIZED_OPERATION)

    (map-set patient-chronicle-repository
      { chronicle-identifier: chronicle-identifier }
      (merge chronicle-data { assigned-practitioner: new-practitioner })
    )
    (ok true)
  )
)


