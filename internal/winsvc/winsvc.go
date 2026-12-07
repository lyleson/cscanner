//go:build windows

// Package winsvc is the Windows service plumbing the agent needs: running under
// the service control manager (SCM) and restarting an SCM service from a process
// that outlives the stop.
//
// It is deliberately smaller than golang.org/x/sys/windows/svc: this module has no
// dependencies (see go.mod), and the agent needs only these few SCM calls. One
// service per process is assumed, which is how the agent runs.
package winsvc

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procStartServiceCtrlDispatcher   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerEx = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus             = advapi32.NewProc("SetServiceStatus")
	procOpenSCManager                = advapi32.NewProc("OpenSCManagerW")
	procOpenService                  = advapi32.NewProc("OpenServiceW")
	procCloseServiceHandle           = advapi32.NewProc("CloseServiceHandle")
	procControlService               = advapi32.NewProc("ControlService")
	procQueryServiceStatus           = advapi32.NewProc("QueryServiceStatus")
	procStartService                 = advapi32.NewProc("StartServiceW")
)

const (
	// Service controls (SERVICE_CONTROL_*).
	controlStop     = 1
	controlShutdown = 5

	// Service states (SERVICE_*_*) and accepted controls.
	stateStopped      = 1
	stateStartPending = 2
	stateStopPending  = 3
	stateRunning      = 4
	acceptStop        = 1
	acceptShutdown    = 4
	win32OwnProcess   = 0x10

	// Service access rights.
	scManagerConnect   = 0x0001
	serviceQueryStatus = 0x0004
	serviceStart       = 0x0010
	serviceStop        = 0x0020

	// callNotImplemented is ERROR_CALL_NOT_IMPLEMENTED, which is what a control
	// handler returns for a control it does not implement.
	callNotImplemented = 120

	// stopWaitHint tells the SCM how long a stop may take, so it waits for the sync
	// in flight instead of killing the process at once.
	stopWaitHint = 30 * time.Second
	pollInterval = 100 * time.Millisecond
)

// Errno values the restart distinguishes; syscall does not name them all.
const (
	errServiceAlreadyRunning   = syscall.Errno(1056)
	errServiceNotActive        = syscall.Errno(1062)
	errFailedControllerConnect = syscall.Errno(1063)
)

// status is SERVICE_STATUS.
type status struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

// tableEntry is SERVICE_TABLE_ENTRYW.
type tableEntry struct {
	name *uint16
	proc uintptr
}

// service is one service this process runs.
type service struct {
	serve  func(context.Context) error
	cancel context.CancelFunc

	// mu guards handle and state, which the SCM thread writes and a control
	// handler reads.
	mu     sync.Mutex
	handle uintptr
	state  uint32

	// done receives serve's error, so the main function reports the state the
	// agent actually exited in.
	done chan error
}

// request is the service the SCM is about to call this process for. The SCM calls
// the service main function on its own thread, so the request is handed over and
// the outcome handed back.
type request struct {
	name  string
	serve func(context.Context) error

	mu  sync.Mutex
	err error
}

func (r *request) finish(err error) {
	r.mu.Lock()
	r.err = err
	r.mu.Unlock()
}

func (r *request) outcome() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

var (
	// mu guards the request handed to the SCM thread and the service it is running.
	mu        sync.Mutex
	requested *request
	// current is the service whose control handler is registered; nil in a console
	// process.
	current *service

	serviceMainCallback = syscall.NewCallback(serviceMain)
	handlerCallback     = syscall.NewCallback(handleControl)
)

// Run runs serve under the SCM when this process was started by it, and reports
// handled=false without running anything when the process is an ordinary console
// process: one binary is both the service and an interactive agent.
func Run(name string, serve func(context.Context) error) (bool, error) {
	if name == "" {
		return false, errors.New("winsvc: a service name is required")
	}
	tableName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return false, fmt.Errorf("winsvc: %q is not a service name: %w", name, err)
	}
	req := &request{name: name, serve: serve}
	mu.Lock()
	requested = req
	mu.Unlock()

	// The SCM starts the service whose name matches this table; the empty second
	// entry terminates it. The dispatcher has to be called from the process's
	// main thread, which the Go runtime does not guarantee a goroutine stays on.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	table := [2]tableEntry{{name: tableName, proc: serviceMainCallback}}
	ok, _, callErr := procStartServiceCtrlDispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
	runtime.KeepAlive(table)
	runtime.KeepAlive(tableName)
	mu.Lock()
	requested = nil
	mu.Unlock()
	if ok == 0 {
		// ERROR_FAILED_SERVICE_CONTROLLER_CONNECT is the SCM saying this process
		// was not started by it: that is a console run, not a failure.
		if errors.Is(errnoOr(callErr), errFailedControllerConnect) {
			return false, nil
		}
		return false, fmt.Errorf("winsvc: connecting to the service control manager for %q: %w", name, errnoOr(callErr))
	}
	// The dispatcher returns once the service main function it called has
	// returned, so the agent's error is ready here.
	return true, req.outcome()
}

// serviceMain is the SERVICE_MAIN_FUNCTIONW the SCM calls on its own thread. It
// registers the control handler, reports the state transitions and runs serve
// until the service stops.
func serviceMain(_ uint32, _ **uint16) uintptr {
	mu.Lock()
	req := requested
	mu.Unlock()
	if req == nil {
		return 0
	}
	name, err := syscall.UTF16PtrFromString(req.name)
	if err != nil {
		req.finish(err)
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &service{serve: req.serve, cancel: cancel, done: make(chan error, 1)}
	h, _, callErr := procRegisterServiceCtrlHandlerEx.Call(
		uintptr(unsafe.Pointer(name)), handlerCallback, 0)
	runtime.KeepAlive(name)
	if h == 0 {
		req.finish(fmt.Errorf("winsvc: registering the control handler for %q: %w", req.name, errnoOr(callErr)))
		return 0
	}
	s.mu.Lock()
	s.handle = h
	s.mu.Unlock()
	// Published after the status handle, so a control that arrives immediately
	// finds a service that can report it.
	mu.Lock()
	current = s
	mu.Unlock()
	s.report(stateStartPending, 0, 0)
	go func() { s.done <- s.serve(ctx) }()
	s.report(stateRunning, 0, 0)
	serveErr := <-s.done
	var exitCode uint32
	if serveErr != nil {
		exitCode = 1
	}
	s.report(stateStopped, 0, exitCode)
	req.finish(serveErr)
	return 0
}

// handleControl is the HANDLER_FUNCTION_EX for the service. A stop or shutdown
// request cancels the agent so it can finish what it is writing, and the main
// function reports STOPPED once serve returns.
func handleControl(control, _ uintptr, _ uintptr, _ uintptr) uintptr {
	mu.Lock()
	s := current
	mu.Unlock()
	if s == nil {
		return callNotImplemented
	}
	switch control {
	case controlStop, controlShutdown:
		s.report(stateStopPending, stopWaitHint, 0)
		s.cancel()
		return 0
	}
	return callNotImplemented
}

// stateOrder ranks the states a service reports. They only move forward.
func stateOrder(state uint32) int {
	switch state {
	case stateStartPending:
		return 1
	case stateRunning:
		return 2
	case stateStopPending:
		return 3
	case stateStopped:
		return 4
	}
	return 0
}

// mayReport reports whether a service in state from may report state to. A stop
// can arrive between the START_PENDING and RUNNING reports, and the SCM refuses a
// service that reports RUNNING after STOP_PENDING: the RUNNING is dropped and the
// service goes straight to STOPPED once serve returns.
func mayReport(from, to uint32) bool {
	return stateOrder(to) > stateOrder(from)
}

// report sends one SERVICE_STATUS update, unless the state has already been
// overtaken. Reporting is serialised, so the states the SCM sees are the ones
// mayReport allows in the order they were reported.
func (s *service) report(state uint32, waitHint time.Duration, exitCode uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 || !mayReport(s.state, state) {
		return
	}
	s.state = state
	st := status{
		ServiceType:   win32OwnProcess,
		CurrentState:  state,
		Win32ExitCode: exitCode,
		WaitHint:      uint32(waitHint / time.Millisecond),
	}
	// The controls are advertised from the first report, so an operator can abort
	// a startup that has not finished. The SCM rejects a stop with
	// ERROR_INVALID_SERVICE_CONTROL (1052) while controls accepted is zero.
	if state == stateStartPending || state == stateRunning {
		st.ControlsAccepted = acceptStop | acceptShutdown
	}
	procSetServiceStatus.Call(s.handle, uintptr(unsafe.Pointer(&st)))
	runtime.KeepAlive(&st)
}

// RestartService stops the named service and starts it again. It has to run in a
// process that outlives the stop: stopping the service ends the agent process, so
// the start cannot come from inside it.
func RestartService(ctx context.Context, name string) error {
	scm, err := openSCManager()
	if err != nil {
		return err
	}
	defer closeHandle(scm)
	h, err := openService(scm, name)
	if err != nil {
		return err
	}
	defer closeHandle(h)
	if err := controlService(h, controlStop); err != nil && !errors.Is(err, errServiceNotActive) {
		return fmt.Errorf("winsvc: stopping service %q: %w", name, err)
	}
	if err := waitForState(ctx, h, stateStopped); err != nil {
		return fmt.Errorf("winsvc: waiting for service %q to stop: %w", name, err)
	}
	if err := startService(h); err != nil && !errors.Is(err, errServiceAlreadyRunning) {
		return fmt.Errorf("winsvc: starting service %q: %w", name, err)
	}
	return nil
}

func openSCManager() (uintptr, error) {
	h, _, callErr := procOpenSCManager.Call(0, 0, scManagerConnect)
	if h == 0 {
		return 0, fmt.Errorf("winsvc: opening the service control manager: %w", errnoOr(callErr))
	}
	return h, nil
}

func openService(scm uintptr, name string) (uintptr, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("winsvc: %q is not a service name: %w", name, err)
	}
	h, _, callErr := procOpenService.Call(scm, uintptr(unsafe.Pointer(namePtr)),
		serviceStop|serviceStart|serviceQueryStatus)
	runtime.KeepAlive(namePtr)
	if h == 0 {
		return 0, fmt.Errorf("winsvc: opening service %q: %w", name, errnoOr(callErr))
	}
	return h, nil
}

func closeHandle(h uintptr) { procCloseServiceHandle.Call(h) }

func controlService(h uintptr, control uint32) error {
	var st status
	ok, _, callErr := procControlService.Call(h, uintptr(control), uintptr(unsafe.Pointer(&st)))
	runtime.KeepAlive(&st)
	if ok == 0 {
		return errnoOr(callErr)
	}
	return nil
}

func queryState(h uintptr) (uint32, error) {
	var st status
	ok, _, callErr := procQueryServiceStatus.Call(h, uintptr(unsafe.Pointer(&st)))
	runtime.KeepAlive(&st)
	if ok == 0 {
		return 0, errnoOr(callErr)
	}
	return st.CurrentState, nil
}

func startService(h uintptr) error {
	ok, _, callErr := procStartService.Call(h, 0, 0)
	if ok == 0 {
		return errnoOr(callErr)
	}
	return nil
}

// waitForState polls until the service reaches want or ctx ends.
func waitForState(ctx context.Context, h uintptr, want uint32) error {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		state, err := queryState(h)
		if err != nil {
			return err
		}
		if state == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// errnoOr returns the errno a failed call reported. Proc.Call reports a zero errno
// as "The operation completed successfully", which is a confusing error to hand
// back.
func errnoOr(callErr error) error {
	if errno, ok := callErr.(syscall.Errno); ok && errno != 0 {
		return errno
	}
	return errors.New("the call failed without an error code")
}
