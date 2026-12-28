// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2026 Lindroid Authors
 *
 * This file is subject to the terms and conditions of the GNU General Public
 * License v2. See the file COPYING in the main directory of this archive for
 * more details.
 */

#include "evdi_drv.h"

#include <linux/hrtimer.h>
#include <linux/math64.h>
#include <linux/moduleparam.h>
#include <drm/drm_vblank.h>

/*
 * drm_crtc_vblank_crtc() only exists in newer DRM trees (6.10+).  The SM8650
 * kernel is 6.1, where the same lookup is the device's vblank array indexed
 * by the CRTC index.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 10, 0)
static inline struct drm_vblank_crtc *
evdi_crtc_vblank_crtc(struct drm_crtc *crtc)
{
	return &crtc->dev->vblank[drm_crtc_index(crtc)];
}
#else
static inline struct drm_vblank_crtc *
evdi_crtc_vblank_crtc(struct drm_crtc *crtc)
{
	return drm_crtc_vblank_crtc(crtc);
}
#endif

static int vblank_timer = 1;
module_param(vblank_timer, int, 0644);
MODULE_PARM_DESC(vblank_timer, "1: hrtimer vblanks phase-locked to userspace vsync (default), 0: vblank in the vsync ioctl");

static int vblank_offset_us = 300;
module_param(vblank_offset_us, int, 0644);
MODULE_PARM_DESC(vblank_offset_us, "vblank delay after the estimated vsync, us (default 300)");


#define EVDI_VBLANK_IDLE_PERIODS 6
#define EVDI_VBLANK_RELOCK_NS (500 * NSEC_PER_MSEC)
#define EVDI_VBLANK_GAPS 16

bool evdi_vblank_timer_enabled(void)
{
	return READ_ONCE(vblank_timer) != 0;
}

static s64 evdi_vblank_base_period(struct evdi_vblank *v)
{
	struct drm_crtc *crtc = &v->evdi->pipe[v->slot].crtc;
	struct drm_vblank_crtc *vblank = evdi_crtc_vblank_crtc(crtc);
	s64 p = vblank ? vblank->framedur_ns : 0;

	if (p < 2 * NSEC_PER_MSEC || p > 100 * NSEC_PER_MSEC) {
		u32 hz = READ_ONCE(v->evdi->displays[v->slot].refresh_rate);

		p = (hz >= 10 && hz <= 480) ? div_s64(NSEC_PER_SEC, hz) : 16666667; // lets default to 60 for the sake of it
	}
	return p;
}

static s64 evdi_vblank_next(struct evdi_vblank *v, s64 now)
{
	s64 p = v->period_ns * v->mult;
	s64 t = v->anchor_ns + (s64)READ_ONCE(vblank_offset_us) * NSEC_PER_USEC;
	s64 after = max(now, v->last_fire_ns + p / 2);

	if (t <= after)
		t += (div64_s64(after - t, p) + 1) * p;
	return t;
}

static enum hrtimer_restart evdi_vblank_fire(struct hrtimer *timer)
{
	struct evdi_vblank *v = container_of(timer, struct evdi_vblank, timer);
	struct evdi_device *evdi = v->evdi;
	unsigned long flags;
	s64 now = ktime_get_ns();
	s64 next;

	spin_lock_irqsave(&v->lock, flags);
	if (!v->running || !evdi_vblank_timer_enabled() ||
	    now - v->last_sample_ns > EVDI_VBLANK_IDLE_PERIODS * v->period_ns * v->mult) {
		v->running = false;
		spin_unlock_irqrestore(&v->lock, flags);
		return HRTIMER_NORESTART;
	}
	v->last_fire_ns = ktime_to_ns(hrtimer_get_expires(timer));
	next = evdi_vblank_next(v, now);
	spin_unlock_irqrestore(&v->lock, flags);

	if (READ_ONCE(evdi->displays[v->slot].power_mode) &&
	    !atomic_read(&evdi->events.stopping))
		drm_crtc_handle_vblank(&evdi->pipe[v->slot].crtc);

	hrtimer_set_expires(timer, ns_to_ktime(next));
	return HRTIMER_RESTART;
}

void evdi_vblank_sample(struct evdi_device *evdi, int slot, s64 ts_ns)
{
	struct evdi_vblank *v = &evdi->vblank[slot];
	s64 now = ktime_get_ns();
	bool explicit_ts = ts_ns > 0 && ts_ns <= now && now - ts_ns < 100 * NSEC_PER_MSEC;
	s64 sample = explicit_ts ? ts_ns : now;
	unsigned long flags;
	bool start = false;
	s64 first = 0;
	s64 p, k, pred, err, gap, min_gap;
	int i, mult;

	spin_lock_irqsave(&v->lock, flags);
	p = evdi_vblank_base_period(v);
	if (p != v->period_ns) {
		v->period_ns = p;
		v->locked = false;
	}

	if (!v->locked || sample - v->last_sample_ns > EVDI_VBLANK_RELOCK_NS) {
		v->anchor_ns = sample;
		v->locked = true;
		v->ngaps = 0;
		v->mult = 1;
	} else {
		k = div64_s64(sample - v->anchor_ns + p / 2, p);
		pred = v->anchor_ns + k * p;
		err = sample - pred;
		if (explicit_ts)
			v->anchor_ns = pred + err / 2;
		else if (err < 0)
			v->anchor_ns = pred + err;
		else
			v->anchor_ns = pred + err / 32;

		// Android do fun stuff ocasionally
		gap = sample - v->last_sample_ns;
		v->gaps[v->ngaps++ % EVDI_VBLANK_GAPS] = gap;
		if (v->ngaps >= EVDI_VBLANK_GAPS) {
			min_gap = S64_MAX;
			for (i = 0; i < EVDI_VBLANK_GAPS; i++)
				min_gap = min(min_gap, v->gaps[i]);
			mult = (int)div64_s64(min_gap + p / 2, p);
			v->mult = clamp(mult, 1, 4);
		}
	}
	v->last_sample_ns = sample;
	if (!v->running) {
		v->running = true;
		v->last_fire_ns = 0;
		first = evdi_vblank_next(v, now);
		start = true;
	}
	spin_unlock_irqrestore(&v->lock, flags);

	if (start)
		hrtimer_start(&v->timer, ns_to_ktime(first), HRTIMER_MODE_ABS);
}

void evdi_vblank_init(struct evdi_device *evdi)
{
	int i;

	for (i = 0; i < LINDROID_MAX_CONNECTORS; i++) {
		struct evdi_vblank *v = &evdi->vblank[i];

		memset(v, 0, sizeof(*v));
		v->evdi = evdi;
		v->slot = i;
		v->mult = 1;
		spin_lock_init(&v->lock);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
		hrtimer_setup(&v->timer, evdi_vblank_fire, CLOCK_MONOTONIC, HRTIMER_MODE_ABS);
#else
		hrtimer_init(&v->timer, CLOCK_MONOTONIC, HRTIMER_MODE_ABS);
		v->timer.function = evdi_vblank_fire;
#endif
	}
}

void evdi_vblank_cleanup(struct evdi_device *evdi)
{
	int i;

	for (i = 0; i < LINDROID_MAX_CONNECTORS; i++) {
		struct evdi_vblank *v = &evdi->vblank[i];
		unsigned long flags;

		spin_lock_irqsave(&v->lock, flags);
		v->running = false;
		spin_unlock_irqrestore(&v->lock, flags);
		hrtimer_cancel(&v->timer);
	}
}
