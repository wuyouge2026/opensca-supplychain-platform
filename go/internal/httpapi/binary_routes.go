package httpapi

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strings"

	"opensca/go/internal/binaryupload"
)

// 本文件承接旧 Python POST /api/binary/upload（Phase 3k）：
// Go 以流式 multipart 将文件落临时文件（不整包读入内存），再调用
// internal/binaryupload（过渡期 Python 桥复用现有 ELF/PE/固件/L1/L2 分析实现）。

const maxBinaryUploadBytes = 500 << 20

func (s *Server) registerBinaryRoutes() {
	s.mux.Handle("POST /api/binary/upload", s.requireInternal(http.HandlerFunc(s.handleBinaryUpload)))
}

func (s *Server) handleBinaryUpload(w http.ResponseWriter, r *http.Request) {
	reader, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "请求必须为 multipart/form-data")
		return
	}
	var (
		tmpPath   string
		filename  string
		projectID string
	)
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "解析 multipart 失败: "+err.Error())
			return
		}
		name := part.FormName()
		switch name {
		case "file":
			filename = part.FileName()
			if filename == "" {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "未提供文件")
				return
			}
			tmp, createErr := os.CreateTemp("", "opensca-binary-upload-*")
			if createErr != nil {
				_ = part.Close()
				writeError(w, http.StatusInternalServerError, "创建上传临时文件失败")
				return
			}
			n, copyErr := io.Copy(tmp, io.LimitReader(part, maxBinaryUploadBytes+1))
			closeErr := tmp.Close()
			_ = part.Close()
			if copyErr != nil || closeErr != nil {
				_ = os.Remove(tmp.Name())
				writeError(w, http.StatusInternalServerError, "读取上传文件失败")
				return
			}
			if n > maxBinaryUploadBytes {
				_ = os.Remove(tmp.Name())
				writeError(w, http.StatusRequestEntityTooLarge, "文件过大，最大支持 500MB")
				return
			}
			if tmpPath != "" {
				_ = os.Remove(tmpPath)
			}
			tmpPath = tmp.Name()
		case "project_id":
			raw, _ := io.ReadAll(io.LimitReader(part, 4096))
			projectID = strings.TrimSpace(string(raw))
			_ = part.Close()
		default:
			_ = part.Close()
		}
	}
	if tmpPath == "" {
		writeError(w, http.StatusBadRequest, "未提供文件")
		return
	}
	result, err := binaryupload.Run(r.Context(), binaryupload.ConfigFromEnv(), tmpPath, filename, projectID)
	if err != nil {
		var uploadErr *binaryupload.UploadError
		if errors.As(err, &uploadErr) {
			writeError(w, uploadErr.Status, uploadErr.Detail)
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}
