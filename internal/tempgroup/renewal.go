package tempgroup

import (
	"fmt"
	"time"
)

// RequestRenewal 提交续期申请。已经失效（expired/revoked）的资格不能再续，
// 手动延长无法覆盖已经失效的历史资格。
func (s *Service) RequestRenewal(membershipID, reason string, requestedExpiry time.Time) (*RenewalRequest, error) {
	m, err := s.store.GetMembership(membershipID)
	if err != nil {
		return nil, err
	}
	s.Refresh(m)
	if m.Status != StatusActive && m.Status != StatusScheduled {
		return nil, fmt.Errorf("%w: cannot renew %s membership; create a new membership instead",
			ErrInvalidState, m.Status)
	}
	if !requestedExpiry.After(m.ExpireAt) {
		return nil, fmt.Errorf("%w: requested expiry must extend current expiry %s",
			ErrInvalidInput, m.ExpireAt.Format(time.RFC3339))
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	r := &RenewalRequest{
		ID: id, MembershipID: m.ID, GroupID: m.GroupID, UserID: m.UserID,
		RequestedFor: requestedExpiry, Reason: reason,
		Status: RenewalPending, CreatedAt: s.now(),
	}
	s.store.PutRenewal(r)
	s.notifyMember(m, "临时组成员资格续期待审批",
		fmt.Sprintf("续期申请 %s 已提交，期望到期时间 %s，等待管理员审批。",
			r.ID, requestedExpiry.Format(time.RFC3339)))
	return r, nil
}

// ApproveRenewal 审批通过续期：在受最长延长上限约束的前提下延长到期时间。
// 当前资格区间归档为不可变历史，再开启新的区间，历史资格不会被覆盖。
func (s *Service) ApproveRenewal(renewalID, approverID string) (*RenewalRequest, error) {
	r, err := s.store.GetRenewal(renewalID)
	if err != nil {
		return nil, err
	}
	if r.Status != RenewalPending {
		return nil, fmt.Errorf("%w: renewal already %s", ErrInvalidState, r.Status)
	}
	if approverID == "" {
		return nil, fmt.Errorf("%w: approver_id is required", ErrInvalidInput)
	}
	m, err := s.store.GetMembership(r.MembershipID)
	if err != nil {
		return nil, err
	}
	s.Refresh(m)
	// 审批期间资格已到期：拒绝延长，历史资格保持失效状态。
	if m.Status != StatusActive && m.Status != StatusScheduled {
		return nil, fmt.Errorf("%w: membership already %s, renewal cannot restore it",
			ErrInvalidState, m.Status)
	}
	extension := r.RequestedFor.Sub(m.ExpireAt)
	if extension <= 0 {
		return nil, fmt.Errorf("%w: requested expiry must extend current expiry", ErrInvalidInput)
	}
	if extension > s.maxRenewal {
		return nil, fmt.Errorf("%w: extension %s exceeds max %s",
			ErrInvalidInput, extension, s.maxRenewal)
	}

	now := s.now()
	newExpiry := r.RequestedFor
	// 把当前区间归档为不可变历史，再在同一资格上开启新的有效区间。
	s.archive(m, m.StartAt, m.ExpireAt, intervalRenewed)
	m.StartAt = m.ExpireAt
	m.ExpireAt = newExpiry
	m.ReminderSentFor = nil

	r.Status = RenewalApproved
	r.ApproverID = approverID
	r.DecidedAt = &now
	r.Token = s.signRenewal(m.ID, m.UserID, newExpiry)

	s.store.PutMembership(m)
	s.store.PutRenewal(r)
	s.notifyMember(m, "临时组成员资格续期已批准",
		fmt.Sprintf("续期已批准，新的到期时间为 %s。", newExpiry.Format(time.RFC3339)))
	return r, nil
}

// RejectRenewal 驳回续期申请，资格维持原到期时间不变。
func (s *Service) RejectRenewal(renewalID, approverID, reason string) (*RenewalRequest, error) {
	r, err := s.store.GetRenewal(renewalID)
	if err != nil {
		return nil, err
	}
	if r.Status != RenewalPending {
		return nil, fmt.Errorf("%w: renewal already %s", ErrInvalidState, r.Status)
	}
	if approverID == "" {
		return nil, fmt.Errorf("%w: approver_id is required", ErrInvalidInput)
	}
	now := s.now()
	r.Status = RenewalRejected
	r.ApproverID = approverID
	r.RejectReason = reason
	r.DecidedAt = &now
	s.store.PutRenewal(r)
	if m, err := s.store.GetMembership(r.MembershipID); err == nil {
		s.notifyMember(m, "临时组成员资格续期被驳回", reason)
	}
	return r, nil
}

// GetRenewal 返回单个续期申请。
func (s *Service) GetRenewal(id string) (*RenewalRequest, error) {
	return s.store.GetRenewal(id)
}

// ListRenewals 返回某条资格的全部续期申请。
func (s *Service) ListRenewals(membershipID string) ([]*RenewalRequest, error) {
	if _, err := s.store.GetMembership(membershipID); err != nil {
		return nil, err
	}
	return s.store.RenewalsFor(membershipID), nil
}

// SendReminders 向进入到期提醒窗口的资格发送一次性提醒。
// 同一到期时间只提醒一次；续期产生新到期时间后会重新具备提醒资格。
func (s *Service) SendReminders() int {
	now := s.now()
	sent := 0
	for _, m := range s.store.Memberships() {
		s.Refresh(m)
		if m.Status != StatusActive && m.Status != StatusScheduled {
			continue
		}
		if !now.Before(m.ExpireAt.Add(-s.remindIn)) &&
			(m.ReminderSentFor == nil || !m.ReminderSentFor.Equal(m.ExpireAt)) {
			s.notifyMember(m, "临时组成员资格即将到期",
				fmt.Sprintf("您在组 %s 的临时资格将于 %s 到期，届时将被自动移除，请及时申请续期。",
					m.GroupID, m.ExpireAt.Format(time.RFC3339)))
			expiry := m.ExpireAt
			m.ReminderSentFor = &expiry
			s.store.PutMembership(m)
			sent++
		}
	}
	return sent
}

// RunMaintenance 执行一轮维护：推进到期移除，再发送到期提醒。
// 后台定时器与手动触发共用同一逻辑。
func (s *Service) RunMaintenance() (expired, reminded int) {
	for _, m := range s.store.Memberships() {
		before := m.Status
		s.Refresh(m)
		if before != StatusExpired && m.Status == StatusExpired {
			expired++
		}
	}
	reminded = s.SendReminders()
	return expired, reminded
}

// StartMaintenance 启动后台维护循环，直到 stop 关闭。
func (s *Service) StartMaintenance(interval time.Duration, stop <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.RunMaintenance()
		}
	}
}
