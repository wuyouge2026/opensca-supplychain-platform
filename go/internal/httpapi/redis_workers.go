package httpapi

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync/atomic"
	"time"

	"opensca/go/internal/tasks"
)

const (
	redisLeaseTTL     = 60 * time.Second
	redisLeaseRefresh = 20 * time.Second
	redisReclaimEvery = 15 * time.Second
	redisReclaimIdle  = 60 * time.Second
	redisReadBlock    = 2 * time.Second
)

// startRedisWorkers 启动本副本的队列消费循环。
//
// 同一条消息只会被消费组内一个副本领取；副本崩溃后消息留在 PEL，
// 由其他副本在空闲超过 redisReclaimIdle 且租约过期后认领重试。
func (s *Server) startRedisWorkers() {
	ctx, cancel := context.WithCancel(context.Background())
	s.bgCancel = cancel
	host, _ := os.Hostname()
	consumer := fmt.Sprintf("%s-%d-%d", host, os.Getpid(), time.Now().UnixNano()%1000000)
	log.Printf("tasks: redis 多副本模式已启用，消费者=%s stream=%s group=opensca-go", consumer, tasks.RedisTaskStream())

	workers := s.cfg.RedisWorkers
	if workers <= 0 {
		workers = 1
	}
	for i := 0; i < workers; i++ {
		go s.readRedisLoop(ctx, consumer)
	}

	go func() {
		ticker := time.NewTicker(redisReclaimEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				claimCtx, claimCancel := context.WithTimeout(ctx, 10*time.Second)
				msgs, err := s.redisTasks.AutoClaim(claimCtx, consumer, redisReclaimIdle)
				claimCancel()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					log.Printf("tasks: redis 认领滞留任务失败: %v", err)
					continue
				}
				for _, msg := range msgs {
					if ctx.Err() != nil {
						return
					}
					s.handleRedisTask(ctx, consumer, msg)
				}
			}
		}
	}()
}

func (s *Server) readRedisLoop(ctx context.Context, consumer string) {
	for {
		if ctx.Err() != nil {
			return
		}
		msg, ok, err := s.redisTasks.ReadGroup(ctx, consumer, redisReadBlock)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("tasks: redis 读取任务队列失败: %v", err)
			sleepCtx(ctx, 500*time.Millisecond)
			continue
		}
		if !ok {
			continue
		}
		s.handleRedisTask(ctx, consumer, msg)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (s *Server) handleRedisTask(ctx context.Context, consumer string, msg tasks.QueueMessage) {
	task, ok, err := s.getTaskChecked(msg.TaskID)
	if err != nil {
		// Redis 暂不可用：不 ACK，留给租约/空闲超时后的重新认领，避免丢任务。
		log.Printf("tasks: redis 读取任务状态失败 task=%s: %v", msg.TaskID, err)
		return
	}
	if !ok || tasks.IsTerminal(task.Status) {
		ackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.redisTasks.Ack(ackCtx, msg.ID)
		cancel()
		return
	}
	// 其他副本仍在执行（租约有效）：不重复执行，也不 ACK，等待原副本完成或崩溃后租约过期。
	checkCtx, checkCancel := context.WithTimeout(context.Background(), 5*time.Second)
	held := s.redisTasks.LeaseHeld(checkCtx, msg.TaskID)
	checkCancel()
	if held {
		return
	}
	leaseCtx, leaseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	acquired, err := s.redisTasks.AcquireLease(leaseCtx, msg.TaskID, consumer, redisLeaseTTL)
	leaseCancel()
	if err != nil {
		log.Printf("tasks: redis 获取任务租约失败 task=%s: %v", msg.TaskID, err)
		return
	}
	if !acquired {
		return
	}

	var leaseLost atomic.Bool
	leaseCtxBG, leaseStop := context.WithCancel(ctx)
	leaseDone := make(chan struct{})
	go func() {
		defer close(leaseDone)
		ticker := time.NewTicker(redisLeaseRefresh)
		defer ticker.Stop()
		for {
			select {
			case <-leaseCtxBG.Done():
				return
			case <-ticker.C:
				refreshCtx, refreshCancel := context.WithTimeout(context.Background(), 5*time.Second)
				stillOwner, err := s.redisTasks.RefreshLease(refreshCtx, msg.TaskID, consumer, redisLeaseTTL)
				refreshCancel()
				if err != nil {
					// 续租失败说明共享状态不可确认；继续执行可能超过 TTL 后被另一副本接管，
					// 宁可取消本次本地执行并保留消息等待重新认领，也不能双跑。
					log.Printf("tasks: redis 续租失败，取消本地执行 task=%s: %v", msg.TaskID, err)
					leaseLost.Store(true)
					s.cancelsCancel(msg.TaskID)
					return
				}
				if !stillOwner {
					// 租约已被其他副本接管：放弃本地执行，避免双跑，且不能 ACK
					// （消息已归新副本处理，ACK 会破坏其崩溃恢复）。
					leaseLost.Store(true)
					s.cancelsCancel(msg.TaskID)
					return
				}
			}
		}
	}()

	s.executeTask(msg.TaskID)
	// 停止续租并释放租约。
	leaseStop()
	<-leaseDone
	releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	s.redisTasks.ReleaseLease(releaseCtx, msg.TaskID, consumer)
	// 只有确认任务已到终态（或已不存在）且没有被接管时才 ACK；
	// Redis 故障/执行未完成时保留消息，等待重新认领。
	ackable := false
	if final, ok, getErr := s.getTaskChecked(msg.TaskID); getErr == nil {
		ackable = !ok || tasks.IsTerminal(final.Status)
	}
	if ctx.Err() == nil && !leaseLost.Load() && ackable {
		_ = s.redisTasks.Ack(releaseCtx, msg.ID)
	}
	releaseCancel()
}

func (s *Server) cancelsCancel(taskID string) {
	if cancel, ok := s.cancels.Load(taskID); ok {
		if fn, ok := cancel.(context.CancelFunc); ok {
			fn()
		}
	}
}
