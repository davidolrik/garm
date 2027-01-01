package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	webpush "github.com/SherClockHolmes/webpush-go"

	"go.olrik.dev/garm/internal/approval"
	"go.olrik.dev/garm/internal/store"
)

type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

func (s *Server) initPush() error {
	s.vapidPriv, s.vapidPub = s.store.Setting("vapid_private"), s.store.Setting("vapid_public")
	if s.vapidPriv != "" && s.vapidPub != "" {
		return nil
	}
	priv, pub, err := webpush.GenerateVAPIDKeys()
	if err != nil {
		return err
	}
	if err := s.store.SetSetting("vapid_private", priv); err != nil {
		return err
	}
	if err := s.store.SetSetting("vapid_public", pub); err != nil {
		return err
	}
	s.vapidPriv, s.vapidPub = priv, pub
	return nil
}

func (s *Server) pushKey(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"key": s.vapidPub})
}

func (s *Server) pushSubscribe(w http.ResponseWriter, r *http.Request) {
	var sub struct {
		Endpoint string `json:"endpoint"`
		Keys     struct {
			P256dh string `json:"p256dh"`
			Auth   string `json:"auth"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&sub); err != nil {
		fail(w, 400, "bad subscription")
		return
	}
	// The daemon will POST to this URL, so it must be a real https endpoint.
	u, err := url.Parse(sub.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || sub.Keys.P256dh == "" || sub.Keys.Auth == "" {
		fail(w, 400, "bad subscription")
		return
	}
	if err := s.store.SavePushSub(store.PushSub{UserID: userOf(r).ID, Endpoint: sub.Endpoint,
		P256dh: sub.Keys.P256dh, Auth: sub.Keys.Auth}); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) pushTest(w http.ResponseWriter, r *http.Request) {
	n := s.push(userOf(r), map[string]any{"test": true}, time.Minute)
	writeJSON(w, map[string]any{"sent": n})
}

// push sends one message to each of the user's devices and returns how many
// the push services accepted. Failures are logged; a request whose push
// fails still waits on the Pending page until it times out.
func (s *Server) push(u *store.User, payload map[string]any, ttl time.Duration) int {
	subs, err := s.store.PushSubs(u.ID)
	if err != nil {
		s.log.Error("push: list subscriptions", "err", err)
		return 0
	}
	msg, _ := json.Marshal(payload)
	contact := s.cfg.Web.PushContact
	if contact == "" {
		contact = s.cfg.Web.Origin
	}
	sent := 0
	for _, sub := range subs {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		resp, err := webpush.SendNotificationWithContext(ctx, msg,
			&webpush.Subscription{Endpoint: sub.Endpoint, Keys: webpush.Keys{P256dh: sub.P256dh, Auth: sub.Auth}},
			&webpush.Options{HTTPClient: s.pushClient, Subscriber: contact, VAPIDPublicKey: s.vapidPub,
				VAPIDPrivateKey: s.vapidPriv, TTL: max(int(ttl.Seconds()), 1), Urgency: webpush.UrgencyHigh})
		cancel()
		if err != nil {
			s.log.Error("push failed", "user", u.Name, "err", err)
			continue
		}
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound:
			// The device unsubscribed.
			s.store.DropPushSub(sub.Endpoint)
			s.log.Warn("push subscription gone, removed", "user", u.Name)
		case resp.StatusCode >= 300:
			s.log.Error("push rejected", "user", u.Name, "status", resp.StatusCode)
		default:
			sent++
		}
	}
	return sent
}

// Notify implements approval.Notifier: one push per new pending request, to
// everyone who may answer it. The payload is only the request ID; the
// details load from the signed-in page.
func (s *Server) Notify(p approval.Pending) {
	for _, name := range p.Audience() {
		u, err := s.store.UserByName(name)
		if err != nil {
			continue
		}
		// The push service drops the message once the request would have
		// timed out anyway.
		if n := s.push(u, map[string]any{"id": p.ID}, time.Until(p.Expires)); n == 0 {
			s.log.Warn("no push delivered; request waits on the Pending page", "user", name, "request", p.ID)
		}
	}
}

// Clear is a no-op on purpose. iOS revokes a web push subscription that
// receives pushes without showing a notification, so a "close this" push is
// not an option; the app itself closes notifications for requests that are
// no longer pending whenever it is open.
func (s *Server) Clear(p approval.Pending) {}
