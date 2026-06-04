package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func NormalizePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("path is required")
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}

	cleaned := filepath.Clean(abs)
	info, err := os.Stat(cleaned)
	if err != nil {
		return "", err
	}
	if info == nil {
		return "", errors.New("path not found")
	}

	return cleaned, nil
}

func IsExecutableFile(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".exe")
}

func CollectExecutables(root string, recursive bool) ([]string, error) {
	root, err := NormalizePath(root)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("path must be a directory")
	}

	var result []string
	if recursive {
		err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			if IsExecutableFile(path) {
				result = append(result, filepath.Clean(path))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	} else {
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			path := filepath.Join(root, entry.Name())
			if IsExecutableFile(path) {
				result = append(result, filepath.Clean(path))
			}
		}
	}

	slices.Sort(result)
	return slices.Compact(result), nil
}

func IsWithinDirectory(target, dir string) bool {
	target = filepath.Clean(target)
	dir = filepath.Clean(dir)

	rel, err := filepath.Rel(dir, target)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, "..") && rel != "")
}
