package console

import "time"

func SeedState(now time.Time) State {
	now = now.UTC().Truncate(time.Second)
	pointer := func(value time.Time) *time.Time {
		value = value.UTC()
		return &value
	}

	validCertificate := func(notAfter time.Time) Certificate {
		return Certificate{
			Fingerprint: "SHA256:7ab8d3bb52f9145ed8f3d142a4d00f90d122b8e87961b231c4589b7d9137512f",
			Subject:     "CN=Lin Wei Managed Device",
			Issuer:      "CN=Identity Device CA",
			NotBefore:   pointer(now.AddDate(-1, 0, 0)),
			NotAfter:    pointer(notAfter),
			Status:      CertificateValid,
		}
	}

	revokedAt := now.AddDate(0, 0, -24)
	verifiedRecently := now.Add(-26 * time.Hour)
	verifiedEarlier := now.AddDate(0, 0, -45)
	verifiedLongAgo := now.AddDate(0, 0, -240)

	return State{
		Version: stateVersion,
		Users: []User{
			{ID: "usr_001", Name: "林伟", Email: "lin.wei@example.com", MFAEnabled: true},
			{ID: "usr_002", Name: "陈宇", Email: "chen.yu@example.com", MFAEnabled: false},
		},
		Devices: []Device{
			{
				ID:             "dev_7f3a",
				UserID:         "usr_001",
				Name:           "MacBook Pro 14",
				Platform:       "macOS 15.2",
				RegisteredAt:   now.AddDate(0, -3, 0),
				LastVerifiedAt: &verifiedRecently,
				Certificate:    validCertificate(now.AddDate(0, 8, 0)),
			},
			{
				ID:             "dev_a91c",
				UserID:         "usr_001",
				Name:           "iPhone 16 Pro",
				Platform:       "iOS 19.1",
				RegisteredAt:   now.AddDate(0, -2, 0),
				LastVerifiedAt: &verifiedEarlier,
				Certificate:    validCertificate(now.AddDate(0, 0, 12)),
			},
			{
				ID:             "dev_44de",
				UserID:         "usr_001",
				Name:           "研发工作站",
				Platform:       "Windows 11",
				RegisteredAt:   now.AddDate(-1, -8, 0),
				LastVerifiedAt: &verifiedLongAgo,
				Certificate:    validCertificate(now.AddDate(0, 0, -10)),
				RiskFlags:      []string{"os_outdated"},
			},
			{
				ID:               "dev_29b0",
				UserID:           "usr_001",
				Name:             "旧 iPad",
				Platform:         "iPadOS 18",
				RegisteredAt:     now.AddDate(-2, 0, 0),
				LastVerifiedAt:   pointer(now.AddDate(0, -9, 0)),
				Certificate:      validCertificate(now.AddDate(0, 0, -60)),
				RevokedAt:        &revokedAt,
				RevocationReason: "设备丢失",
			},
			{
				ID:             "dev_b530",
				UserID:         "usr_002",
				Name:           "陈宇的笔记本",
				Platform:       "Ubuntu 24.04",
				RegisteredAt:   now.AddDate(0, -1, 0),
				LastVerifiedAt: &verifiedRecently,
				Certificate:    validCertificate(now.AddDate(0, 6, 0)),
			},
		},
		Sessions: []Session{
			{
				ID: "ses_1001", UserID: "usr_001", DeviceID: "dev_7f3a",
				CreatedAt: now.Add(-5 * time.Hour), LastSeenAt: now.Add(-20 * time.Minute), Active: true,
			},
			{
				ID: "ses_1002", UserID: "usr_001", DeviceID: "dev_a91c",
				CreatedAt: now.Add(-2 * time.Hour), LastSeenAt: now.Add(-35 * time.Minute), Active: true,
			},
			{
				ID: "ses_1003", UserID: "usr_001", DeviceID: "dev_44de",
				CreatedAt: now.Add(-3 * time.Hour), LastSeenAt: now.Add(-40 * time.Minute), Active: true,
			},
			{
				ID: "ses_1004", UserID: "usr_001", DeviceID: "dev_29b0",
				CreatedAt: now.AddDate(0, -9, 0), LastSeenAt: revokedAt, Active: false, RevokedAt: &revokedAt,
			},
			{
				ID: "ses_1005", UserID: "usr_002", DeviceID: "dev_b530",
				CreatedAt: now.Add(-time.Hour), LastSeenAt: now.Add(-10 * time.Minute), Active: true,
			},
		},
		PushCredentials: []PushCredential{
			{
				ID: "push_2001", UserID: "usr_001", DeviceID: "dev_7f3a",
				Provider: "apns", TokenHint: "apns_…8f21", CreatedAt: now.AddDate(0, -3, 0), Active: true,
			},
			{
				ID: "push_2002", UserID: "usr_001", DeviceID: "dev_a91c",
				Provider: "apns", TokenHint: "apns_…c73a", CreatedAt: now.AddDate(0, -2, 0), Active: true,
			},
			{
				ID: "push_2003", UserID: "usr_001", DeviceID: "dev_44de",
				Provider: "fcm", TokenHint: "fcm_…04de", CreatedAt: now.AddDate(-1, -8, 0), Active: true,
			},
			{
				ID: "push_2004", UserID: "usr_001", DeviceID: "dev_29b0",
				Provider: "apns", TokenHint: "apns_…19bf", CreatedAt: now.AddDate(-2, 0, 0),
				Active: false, RevokedAt: &revokedAt,
			},
			{
				ID: "push_2005", UserID: "usr_002", DeviceID: "dev_b530",
				Provider: "fcm", TokenHint: "fcm_…b530", CreatedAt: now.AddDate(0, -1, 0), Active: true,
			},
		},
	}
}
