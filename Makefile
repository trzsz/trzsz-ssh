BIN_DIR  := ./bin
PREFIX   ?= /usr
BIN_DST  ?= $(PREFIX)/bin
MAN1_DST ?= $(PREFIX)/share/man/man1
PANDOC   ?= pandoc

ifdef GOOS
	ifeq (${GOOS}, windows)
		WIN_TARGET := True
	endif
else
	ifeq (${OS}, Windows_NT)
		WIN_TARGET := True
	endif
endif

ifdef WIN_TARGET
	TSSH := tssh.exe
else
	TSSH := tssh
endif

ifeq (${OS}, Windows_NT)
	RM := PowerShell -Command Remove-Item -Force
	GO_TEST := go test
else
	RM := rm -f
	GO_TEST := ${shell basename `which gotest 2>/dev/null` 2>/dev/null || echo go test}
endif

.PHONY: all clean man test install

all: ${BIN_DIR}/${TSSH}

${BIN_DIR}/${TSSH}: $(wildcard ./cmd/tssh/*.go ./tssh/*.go) go.mod go.sum
	go build -o ${BIN_DIR}/ ./cmd/tssh

clean:
	$(foreach f, $(wildcard ${BIN_DIR}/*), $(RM) $(f);)

man: tssh.1

tssh.1: tssh.1.md
	$(PANDOC) --standalone --to man -V pandoc-version= --output $@ $<

test:
	${GO_TEST} -p 1 -v -count=1 ./...

install: all
ifdef WIN_TARGET
	@echo install target is not supported for Windows
else
	@mkdir -p ${DESTDIR}${BIN_DST}
	install -m 755 ${BIN_DIR}/tssh ${DESTDIR}${BIN_DST}/tssh
	@mkdir -p ${DESTDIR}${MAN1_DST}
	install -m 644 tssh.1 ${DESTDIR}${MAN1_DST}/tssh.1
endif
