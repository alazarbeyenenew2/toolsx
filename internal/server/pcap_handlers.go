package server

import (
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"wsw/internal/pcap"
)

// failPcap maps packet-analyzer errors.
func (s *Server) failPcap(c *gin.Context, err error) {
	switch {
	case errors.Is(err, pcap.ErrNotFound), errors.Is(err, pcap.ErrNoPacket), errors.Is(err, pcap.ErrNoFlow):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, pcap.ErrNoTraffic):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, pcap.ErrFormat), errors.Is(err, pcap.ErrTruncated), errors.Is(err, pcap.ErrEmpty):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		if strings.Contains(err.Error(), "no packets") {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		s.fail(c, err)
	}
}

// uploadPcap accepts a multipart capture (pcap or pcapng) and analyses it.
func (s *Server) uploadPcap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, pcap.MaxUploadBytes+1<<20)
	fh, err := c.FormFile("file")
	if err != nil {
		badRequest(c, "multipart field 'file' is required (a .pcap or .pcapng, max 1 GB)")
		return
	}
	f, err := fh.Open()
	if err != nil {
		badRequest(c, "cannot read upload")
		return
	}
	defer f.Close()
	capt, err := s.pcap.Create(c.Request.Context(), id, fh.Filename, f)
	if err != nil {
		s.failPcap(c, err)
		return
	}
	c.JSON(http.StatusCreated, capt)
}

func (s *Server) listPcap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	items, err := s.pcap.List(c.Request.Context(), id)
	if err != nil {
		s.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) getPcap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	capt, err := s.pcap.Get(c.Request.Context(), id)
	if err != nil {
		s.failPcap(c, err)
		return
	}
	c.JSON(http.StatusOK, capt)
}

func (s *Server) deletePcap(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.pcap.Delete(c.Request.Context(), id); err != nil {
		s.failPcap(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// pcapTraffic streams the stored flow + packet index (gzip when accepted:
// the JSON compresses ~10x).
func (s *Server) pcapTraffic(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.pcap.Get(c.Request.Context(), id); err != nil {
		s.failPcap(c, err)
		return
	}
	path, err := s.pcap.TrafficFile(id)
	if err != nil {
		s.failPcap(c, err)
		return
	}
	f, err := os.Open(path) //nolint:gosec // server-owned path
	if err != nil {
		s.failPcap(c, pcap.ErrNoTraffic)
		return
	}
	defer f.Close()
	c.Header("Content-Type", "application/json")
	c.Header("Cache-Control", "private, max-age=3600")
	if strings.Contains(c.GetHeader("Accept-Encoding"), "gzip") {
		c.Header("Content-Encoding", "gzip")
		c.Header("Vary", "Accept-Encoding")
		c.Status(http.StatusOK)
		gz, _ := gzip.NewWriterLevel(c.Writer, gzip.BestSpeed)
		_, _ = io.Copy(gz, f)
		_ = gz.Close()
		return
	}
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, f)
}

func (s *Server) pcapPacket(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	frame, err := strconv.Atoi(c.Param("frame"))
	if err != nil {
		badRequest(c, "invalid frame number")
		return
	}
	d, err := s.pcap.Packet(id, frame)
	if err != nil {
		s.failPcap(c, err)
		return
	}
	c.JSON(http.StatusOK, d)
}

func (s *Server) pcapStream(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	flow, err := strconv.Atoi(c.Param("flow"))
	if err != nil {
		badRequest(c, "invalid flow id")
		return
	}
	st, err := s.pcap.Follow(id, flow)
	if err != nil {
		s.failPcap(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}

type pcapExportReq struct {
	Frames []int  `json:"frames"`
	Spec   string `json:"spec"`
	Name   string `json:"name"`
}

// pcapExport writes the chosen frames as a new .pcap download.
func (s *Server) pcapExport(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	var in pcapExportReq
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<20)
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	frames := in.Frames
	if in.Spec != "" {
		frames = append(frames, pcap.ParseFrames(in.Spec, pcap.MaxListPackets)...)
	}
	if len(frames) == 0 {
		badRequest(c, "no frames selected")
		return
	}
	if len(frames) > pcap.MaxListPackets {
		frames = frames[:pcap.MaxListPackets]
	}
	name := strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < 0x20 || r == '/' {
			return '_'
		}
		return r
	}, in.Name)
	if name == "" {
		name = "export"
	}
	c.Header("Content-Type", "application/vnd.tcpdump.pcap")
	c.Header("Content-Disposition", `attachment; filename="`+name+`.pcap"`)
	c.Status(http.StatusOK)
	if err := s.pcap.Export(c.Request.Context(), id, frames, c.Writer); err != nil {
		s.log.Warn("pcap export failed")
	}
}

// --- live capture ----------------------------------------------------------

func (s *Server) failLive(c *gin.Context, err error) {
	switch {
	case errors.Is(err, pcap.ErrLiveDisabled):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, pcap.ErrLiveNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, pcap.ErrLiveBusy):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	case errors.Is(err, pcap.ErrLiveInvalid), errors.Is(err, pcap.ErrLiveNoPackets):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case strings.HasPrefix(err.Error(), "cannot capture on"):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	default:
		s.failPcap(c, err)
	}
}

func (s *Server) liveEnv(c *gin.Context) { c.JSON(http.StatusOK, s.pcap.LiveEnvironment()) }

func (s *Server) listLive(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": s.pcap.ListLive(id)})
}

func (s *Server) startLive(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if _, err := s.projects.Get(c.Request.Context(), id); err != nil {
		s.fail(c, err)
		return
	}
	var in pcap.LiveOptions
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "invalid JSON body")
		return
	}
	info, err := s.pcap.StartLive(id, in)
	if err != nil {
		s.failLive(c, err)
		return
	}
	c.JSON(http.StatusCreated, info)
}

func (s *Server) getLive(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	since, _ := strconv.ParseInt(c.Query("since"), 10, 64)
	limit, _ := strconv.Atoi(c.Query("limit"))
	v, err := s.pcap.GetLive(id, since, limit)
	if err != nil {
		s.failLive(c, err)
		return
	}
	c.JSON(http.StatusOK, v)
}

func (s *Server) stopLive(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	info, err := s.pcap.StopLive(id)
	if err != nil {
		s.failLive(c, err)
		return
	}
	c.JSON(http.StatusOK, info)
}

func (s *Server) snapshotLive(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	capt, err := s.pcap.SnapshotLive(c.Request.Context(), id)
	if err != nil {
		s.failLive(c, err)
		return
	}
	c.JSON(http.StatusCreated, capt)
}

func (s *Server) discardLive(c *gin.Context) {
	id, ok := paramID(c)
	if !ok {
		return
	}
	if err := s.pcap.DiscardLive(id); err != nil {
		s.failLive(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
