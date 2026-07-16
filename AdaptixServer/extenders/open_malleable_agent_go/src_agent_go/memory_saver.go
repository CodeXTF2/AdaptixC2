package main

type memoryData struct {
	memoryID    uint32
	totalSize   uint32
	currentSize uint32
	buffer      []byte
	complete    bool
}

type memorySaver struct {
	chunks map[uint32]*memoryData
}

func newMemorySaver() *memorySaver {
	return &memorySaver{chunks: make(map[uint32]*memoryData)}
}

func (s *memorySaver) writeMemoryData(memoryID uint32, totalSize uint32, data []byte) {
	if s == nil {
		return
	}
	chunk, ok := s.chunks[memoryID]
	if !ok {
		chunk = &memoryData{
			memoryID:  memoryID,
			totalSize: totalSize,
			buffer:    make([]byte, totalSize),
		}
		s.chunks[memoryID] = chunk
	}
	if chunk.complete {
		return
	}
	if chunk.currentSize < chunk.totalSize {
		available := int(chunk.totalSize - chunk.currentSize)
		toCopy := len(data)
		if toCopy > available {
			toCopy = available
		}
		copy(chunk.buffer[chunk.currentSize:], data[:toCopy])
	}
	chunk.currentSize += uint32(len(data))
	chunk.complete = chunk.currentSize == chunk.totalSize
}

func (s *memorySaver) removeMemoryData(memoryID uint32) {
	if s == nil {
		return
	}
	delete(s.chunks, memoryID)
}
