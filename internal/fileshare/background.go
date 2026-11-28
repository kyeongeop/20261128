package fileshare

import (
	"context"
	"time"
)

// BackgroundIndexer 是模拟的后台任务，定期读取共享目录做索引。
// 它与普通用户、访客使用同一个 Store 守卫，冻结后同样被拒绝并审计。
type BackgroundIndexer struct {
	store    *Store
	interval time.Duration
	actor    Actor
}

func NewBackgroundIndexer(store *Store, interval time.Duration) *BackgroundIndexer {
	return &BackgroundIndexer{
		store:    store,
		interval: interval,
		actor:    Actor{ID: "background-indexer", Type: ActorBackground},
	}
}

// Run 按固定间隔执行扫描，直到 ctx 取消。
func (i *BackgroundIndexer) Run(ctx context.Context) {
	ticker := time.NewTicker(i.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = i.ScanOnce()
		}
	}
}

// ScanOnce 执行一次扫描，返回被拒绝或其他错误。
func (i *BackgroundIndexer) ScanOnce() error {
	_, err := i.store.List(i.actor, "/")
	return err
}
