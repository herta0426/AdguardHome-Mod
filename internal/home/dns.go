package home

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/dnsforward"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/querylog"
	"github.com/AdguardTeam/AdGuardHome/internal/snifilter"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/dnscrypt"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/netutil/httputil"
	"github.com/AdguardTeam/golibs/netutil/urlutil"
	yaml "go.yaml.in/yaml/v4"
)

// Default listening ports.
const (
	defaultPortDNS   uint16 = 53
	defaultPortHTTP  uint16 = 80
	defaultPortHTTPS uint16 = 443
	defaultPortQUIC  uint16 = 853
	defaultPortTLS   uint16 = 853
)

// initDNS updates all the fields of the [globalContext] needed to initialize
// the DNS server and initializes it at last.  It also must not be called unless
// [config] and [globalContext] are initialized.  baseLogger, tlsMgr,
// confModifier, httpReg, and mux must not be nil.
func initDNS(
	ctx context.Context,
	baseLogger *slog.Logger,
	tlsManager aghtls.Manager,
	confModifier agh.ConfigModifier,
	httpReg aghhttp.Registrar,
	statsDir string,
	querylogDir string,
	hc *aghnet.HostsContainer,
	mux httputil.Router,
) (err error) {
	anonymizer := config.anonymizer()

	statsConf := stats.Config{
		Logger:            baseLogger.With(slogutil.KeyPrefix, "stats"),
		Filename:          filepath.Join(statsDir, "stats.db"),
		Limit:             time.Duration(config.Stats.Interval),
		ConfigModifier:    confModifier,
		HTTPReg:           httpReg,
		Enabled:           config.Stats.Enabled,
		ShouldCountClient: globalContext.clients.shouldCountClient,
	}

	engine, err := aghnet.NewIgnoreEngine(config.Stats.Ignored, config.Stats.IgnoredEnabled)
	if err != nil {
		return fmt.Errorf("statistics: ignored list: %w", err)
	}

	statsConf.Ignored = engine
	globalContext.stats, err = stats.New(statsConf)
	if err != nil {
		return fmt.Errorf("init stats: %w", err)
	}

	conf := querylog.Config{
		Logger:            baseLogger.With(slogutil.KeyPrefix, "querylog"),
		Anonymizer:        anonymizer,
		ConfigModifier:    confModifier,
		HTTPReg:           httpReg,
		FindClient:        globalContext.clients.findMultiple,
		BaseDir:           querylogDir,
		AnonymizeClientIP: config.DNS.AnonymizeClientIP,
		RotationIvl:       time.Duration(config.QueryLog.Interval),
		MemSize:           config.QueryLog.MemSize,
		Enabled:           config.QueryLog.Enabled,
		FileEnabled:       config.QueryLog.FileEnabled,
	}

	engine, err = aghnet.NewIgnoreEngine(config.QueryLog.Ignored, config.QueryLog.IgnoredEnabled)
	if err != nil {
		return fmt.Errorf("querylog: ignored list: %w", err)
	}

	conf.Ignored = engine
	globalContext.queryLog, err = querylog.New(conf)
	if err != nil {
		return fmt.Errorf("init querylog: %w", err)
	}

	globalContext.filters, err = filtering.New(config.Filtering, nil)
	if err != nil {
		// Don't wrap the error, since it's informative enough as is.
		return err
	}

	params := dnsforward.DNSCreateParams{
		Logger:      baseLogger,
		DNSFilter:   globalContext.filters,
		Stats:       globalContext.stats,
		QueryLog:    globalContext.queryLog,
		PrivateNets: parseSubnetSet(config.DNS.PrivateNets),
		Anonymizer:  anonymizer,
		EtcHosts:    hc,
		TLSManager:  tlsManager,
	}

	err = initDNSServer(
		ctx,
		params,
		httpReg,
		confModifier,
	)
	if err != nil {
		return fmt.Errorf("creating dns server: %w", err)
	}

	for _, route := range config.HTTPConfig.DoH.Routes {
		mux.Handle(route, globalContext.dnsServer)
	}

	// The SNI filtering is started after the DNS server, since it's also
	// started and stopped when the blocking mode changes.
	syncSNIFilter(ctx, baseLogger)

	return nil
}

// sniFilterActive returns true if the SNI filtering must be running right now.
// The strong blocking mode resets the TLS connections along with the DNS
// answers, so the queue is registered whenever that mode is selected.  There
// is no separate switch: nothing in the configuration can turn the queue off
// while the strong mode is on.
func sniFilterActive() (ok bool) {
	filters := globalContext.filters
	if filters == nil {
		return false
	}

	mode, _, _ := filters.BlockingMode()

	return mode == filtering.BlockingModeStrong
}

// syncSNIFilter starts or stops the SNI filtering module according to the
// current configuration.  It's called on startup and after every change of the
// configuration.  The switch is dynamic, so the strong blocking mode doesn't
// require a restart.  l must not be nil.
func syncSNIFilter(ctx context.Context, l *slog.Logger) {
	if globalContext.filters == nil || globalContext.dnsServer == nil {
		// Either the modules aren't initialized yet, or the server is already
		// stopped, in which case the filter must not be started again.
		return
	}

	globalContext.sniLock.Lock()
	defer globalContext.sniLock.Unlock()

	// The DNS queue answers the queries the operator's rules send to it, in
	// any blocking mode, so it doesn't depend on the SNI filter being on.
	syncDNSQueueLocked(ctx, l, globalContext.filters)

	if !sniFilterActive() {
		closeSNIFilterLocked(ctx, l)

		return
	}

	if globalContext.sniFilter != nil {
		// The filter stays in the queue while the protection is paused, since
		// reopening the same queue number fails, so only the state is pushed
		// to it, see [snifilter.Filter.SetProtectionStatus].
		status, until := globalContext.filters.ProtectionStatus()
		globalContext.sniFilter.SetProtectionStatus(status, until)

		return
	}

	err := startSNIFilterLocked(ctx, l, globalContext.filters)
	if err != nil {
		// The SNI filtering is an optional feature that requires the root
		// rights and the netfilter support, so its failure must not stop the
		// rest of the server.
		l.ErrorContext(ctx, "starting the sni filter", slogutil.KeyError, err)
	}
}

// startSNIFilterLocked initializes and starts the SNI filtering module.
// globalContext.sniLock must be held.  l and dnsFilter must not be nil.
func startSNIFilterLocked(
	ctx context.Context,
	l *slog.Logger,
	dnsFilter *filtering.DNSFilter,
) (err error) {
	sni, err := snifilter.New(&snifilter.Config{
		Logger:   l.With(slogutil.KeyPrefix, "snifilter"),
		Filter:   dnsFilter,
		QueryLog: globalContext.queryLog,
		Params:   config.SNIFilter,
	})
	if err != nil {
		// Don't wrap the error, because it's informative enough as is.
		return err
	}

	err = sni.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting: %w", err)
	}

	// The filter may be started while the protection is already paused, so
	// push the current state before the first packet is inspected.
	status, until := dnsFilter.ProtectionStatus()
	sni.SetProtectionStatus(status, until)

	globalContext.sniFilter = sni

	return nil
}

// syncDNSQueueLocked starts or stops the DNS queue according to the current
// configuration.  globalContext.sniLock must be held.  l and dnsFilter must
// not be nil.
func syncDNSQueueLocked(
	ctx context.Context,
	l *slog.Logger,
	dnsFilter *filtering.DNSFilter,
) {
	num := config.SNIFilter.DNSQueueNum
	if num == 0 {
		closeDNSQueueLocked(ctx, l)

		return
	}

	if globalContext.dnsQueue != nil {
		// A running queue keeps its number; changing it needs a restart.
		return
	}

	queue := snifilter.NewDNSQueue(&snifilter.DNSQueueConfig{
		Logger:    l.With(slogutil.KeyPrefix, "dnsqueue"),
		Filter:    dnsFilter,
		Responder: globalContext.dnsServer,
		QueryLog:  globalContext.queryLog,
		Stats:     globalContext.stats,
		StripECH:  config.DNS.StripECH,
		QueueNum:  num,
	})

	err := queue.Start(ctx)
	if err != nil {
		// The DNS blocking is optional, so a failure here leaves the rest of
		// the server untouched.
		l.ErrorContext(ctx, "starting the dns queue", slogutil.KeyError, err)

		return
	}

	globalContext.dnsQueue = queue
}

// closeDNSQueueLocked stops the DNS queue, if it's running.
// globalContext.sniLock must be held.  l must not be nil.
func closeDNSQueueLocked(ctx context.Context, l *slog.Logger) {
	if globalContext.dnsQueue == nil {
		return
	}

	globalContext.dnsQueue.Shutdown()
	globalContext.dnsQueue = nil

	l.DebugContext(ctx, "dns queue is closed")
}

// closeSNIFilter stops the SNI filtering module, if it's running.  l must not
// be nil.  It's safe to call it several times.
func closeSNIFilter(ctx context.Context, l *slog.Logger) {
	globalContext.sniLock.Lock()
	defer globalContext.sniLock.Unlock()

	closeDNSQueueLocked(ctx, l)
	closeSNIFilterLocked(ctx, l)
}

// closeSNIFilterLocked stops the SNI filtering module, if it's running.
// globalContext.sniLock must be held.  l must not be nil.
func closeSNIFilterLocked(ctx context.Context, l *slog.Logger) {
	if globalContext.sniFilter == nil {
		return
	}

	globalContext.sniFilter.Shutdown(ctx)
	globalContext.sniFilter = nil

	l.DebugContext(ctx, "sni filter is closed")
}

// initDNSServer initializes the [context.dnsServer].  To only use the internal
// proxy, none of the arguments are required, but params must be non-nil and
// valid.  In other cases all the arguments also must not be nil.  It also must
// not be called unless [config] and [globalContext] are
// initialized.
func initDNSServer(
	ctx context.Context,
	params dnsforward.DNSCreateParams,
	httpReg aghhttp.Registrar,
	confModifier agh.ConfigModifier,
) (err error) {
	globalContext.dnsServer, err = dnsforward.NewServer(params)
	// TODO(m.kazantsev):  Investigate if the server should be closed in case of
	// error and consider removing this defer.
	defer func() {
		if err != nil {
			closeDNSServer(ctx, params.Logger)
		}
	}()
	if err != nil {
		return fmt.Errorf("creating new dns server: %w", err)
	}

	globalContext.clients.clientChecker = globalContext.dnsServer

	dnsConf, err := newServerConfig(
		&config.DNS,
		config.Clients.Sources,
		config.HTTPConfig.DoH,
		params.TLSManager,
		httpReg,
		globalContext.clients.storage,
		confModifier,
	)
	if err != nil {
		return fmt.Errorf("creating new dns server config: %w", err)
	}

	// Try to prepare the server with disabled private RDNS resolution if it
	// failed to prepare as is.  See TODO on [dnsforward.PrivateRDNSError].
	err = globalContext.dnsServer.Prepare(ctx, dnsConf)
	if _, ok := errors.AsType[*dnsforward.PrivateRDNSError](err); ok {
		l := params.Logger
		l.WarnContext(ctx, "private rdns resolution failed; disabling", slogutil.KeyError, err)

		dnsConf.UsePrivateRDNS = false
		err = globalContext.dnsServer.Prepare(ctx, dnsConf)
	}
	if err != nil {
		return fmt.Errorf("preparing dns server: %w", err)
	}

	return nil
}

// parseSubnetSet parses a slice of subnets.  If the slice is empty, it returns
// a subnet set that matches all locally served networks, see
// [netutil.IsLocallyServed].
func parseSubnetSet(nets []netutil.Prefix) (s netutil.SubnetSet) {
	switch len(nets) {
	case 0:
		// Use an optimized function-based matcher.
		return netutil.SubnetSetFunc(netutil.IsLocallyServed)
	case 1:
		return nets[0].Prefix
	default:
		return netutil.SliceSubnetSet(netutil.UnembedPrefixes(nets))
	}
}

// isRunning checks whether the DNS server is running.
func isRunning() (ok bool) {
	return globalContext.dnsServer != nil && globalContext.dnsServer.IsRunning()
}

func ipsToTCPAddrs(ips []netip.Addr, port uint16) (tcpAddrs []*net.TCPAddr) {
	if ips == nil {
		return nil
	}

	tcpAddrs = make([]*net.TCPAddr, 0, len(ips))
	for _, ip := range ips {
		tcpAddrs = append(tcpAddrs, net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, port)))
	}

	return tcpAddrs
}

// ipsToAddrPorts converts a slice of [netip.Addr] into a slice of
// [netip.AddrPort] with the given port.
func ipsToAddrPorts(ips []netip.Addr, port uint16) (addrs []netip.AddrPort) {
	if ips == nil {
		return nil
	}

	addrs = make([]netip.AddrPort, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, netip.AddrPortFrom(ip, port))
	}

	return addrs
}

func ipsToUDPAddrs(ips []netip.Addr, port uint16) (udpAddrs []*net.UDPAddr) {
	if ips == nil {
		return nil
	}

	udpAddrs = make([]*net.UDPAddr, 0, len(ips))
	for _, ip := range ips {
		udpAddrs = append(udpAddrs, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port)))
	}

	return udpAddrs
}

// newServerConfig converts values from the configuration file into the internal
// DNS server configuration.  All arguments must not be nil.
func newServerConfig(
	dnsConf *dnsConfig,
	clientSrcConf *clientSourcesConfig,
	dohConf *doHConfig,
	tlsManager aghtls.Manager,
	httpReg aghhttp.Registrar,
	clientsContainer dnsforward.ClientsContainer,
	confModifier agh.ConfigModifier,
) (newConf *dnsforward.ServerConfig, err error) {
	hosts := aghalg.CoalesceSlice(dnsConf.BindHosts, []netip.Addr{netutil.IPv4Localhost()})

	fwdConf := dnsConf.Config
	fwdConf.ClientsContainer = clientsContainer

	intTLSConf, err := newDNSTLSConfig(tlsManager, hosts)
	if err != nil {
		return nil, fmt.Errorf("constructing tls config: %w", err)
	}

	newConf = &dnsforward.ServerConfig{
		UDPListenAddrs:         ipsToUDPAddrs(hosts, dnsConf.Port),
		TCPListenAddrs:         ipsToTCPAddrs(hosts, dnsConf.Port),
		Config:                 fwdConf,
		TLSConf:                intTLSConf,
		TLSAllowUnencryptedDoH: dohConf.InsecureEnabled,
		UpstreamTimeout:        time.Duration(dnsConf.UpstreamTimeout),
		ConfModifier:           confModifier,
		HTTPReg:                httpReg,
		LocalPTRResolvers:      dnsConf.PrivateRDNSResolvers,
		UseDNS64:               dnsConf.UseDNS64,
		DNS64Prefixes:          dnsConf.DNS64Prefixes,
		UsePrivateRDNS:         dnsConf.UsePrivateRDNS,
		ServeHTTP3:             dnsConf.ServeHTTP3,
		UseHTTP3Upstreams:      dnsConf.UseHTTP3Upstreams,
		ServePlainDNS:          dnsConf.ServePlainDNS,
		PendingRequestsEnabled: dnsConf.PendingRequests.Enabled,
	}

	var initialAddresses []netip.Addr
	// Context.stats may be nil here if initDNSServer is called from
	// [cmdlineUpdate].
	if sts := globalContext.stats; sts != nil {
		const initialClientsNum = 100
		initialAddresses = globalContext.stats.TopClientsIP(initialClientsNum)
	}

	// Do not set DialContext, PrivateSubnets, and UsePrivateRDNS, because they
	// are set by [dnsforward.Server.Prepare].
	newConf.AddrProcConf = &client.DefaultAddrProcConfig{
		Exchanger:        globalContext.dnsServer,
		AddressUpdater:   &globalContext.clients,
		InitialAddresses: initialAddresses,
		CatchPanics:      true,
		UseRDNS:          clientSrcConf.RDNS,
		UseWHOIS:         clientSrcConf.WHOIS,
	}

	return newConf, nil
}

// newDNSTLSConfig converts values from the configuration file into the internal
// TLS settings for the DNS server.  tlsManager must not be nil.
func newDNSTLSConfig(
	tlsManager aghtls.Manager,
	addrs []netip.Addr,
) (dnsConf *dnsforward.TLSConfig, err error) {
	extTLSConf := tlsManager.ExtendedTLSConfig()

	if extTLSConf == nil || !extTLSConf.Enabled {
		return &dnsforward.TLSConfig{}, nil
	}

	// TODO(e.burkov):  Add tracking for DNSCrypt configuration file changes to
	// the [aghtls.Manager].
	dnsCryptConf, err := newDNSCryptConfig(extTLSConf, addrs)
	if err != nil {
		// Don't wrap the error, because it's informative enough as is.
		return nil, err
	}

	dnsConf = &dnsforward.TLSConfig{
		DNSCryptConf:   dnsCryptConf,
		ServerName:     extTLSConf.ServerName,
		StrictSNICheck: extTLSConf.StrictSNICheck,
	}

	if tlsManager.TLSConfig() == nil {
		return dnsConf, nil
	}

	if extTLSConf.PortHTTPS != 0 {
		dnsConf.HTTPSListenAddrs = ipsToAddrPorts(addrs, extTLSConf.PortHTTPS)
	}

	if extTLSConf.PortDNSOverTLS != 0 {
		dnsConf.TLSListenAddrs = ipsToTCPAddrs(addrs, extTLSConf.PortDNSOverTLS)
	}

	if extTLSConf.PortDNSOverQUIC != 0 {
		dnsConf.QUICListenAddrs = ipsToUDPAddrs(addrs, extTLSConf.PortDNSOverQUIC)
	}

	return dnsConf, nil
}

// newDNSCryptConfig converts values from the configuration file into the
// internal DNSCrypt settings for the DNS server.  extTLSConf must not be nil.
func newDNSCryptConfig(
	extTLSConf *aghtls.ExtendedTLSConfig,
	addrs []netip.Addr,
) (dnsCryptConf *dnsforward.DNSCryptConfig, err error) {
	if extTLSConf.PortDNSCrypt == 0 {
		return nil, nil
	}

	if extTLSConf.DNSCryptConfigFile == "" {
		return nil, fmt.Errorf("dnscrypt_config_file: %w", errors.ErrEmptyValue)
	}

	f, err := os.Open(extTLSConf.DNSCryptConfigFile)
	if err != nil {
		return nil, fmt.Errorf("opening dnscrypt config: %w", err)
	}
	defer func() { err = errors.WithDeferred(err, f.Close()) }()

	rc := &dnscrypt.ResolverConfig{}
	err = yaml.NewDecoder(f).Decode(rc)
	if err != nil {
		return nil, fmt.Errorf("decoding dnscrypt config: %w", err)
	}

	err = rc.Validate()
	if err != nil {
		return nil, fmt.Errorf("validating dnscrypt config: %w", err)
	}

	cert, err := rc.NewCert()
	if err != nil {
		return nil, fmt.Errorf("creating dnscrypt cert: %w", err)
	}

	return &dnsforward.DNSCryptConfig{
		ResolverCert:   cert,
		UDPListenAddrs: ipsToUDPAddrs(addrs, extTLSConf.PortDNSCrypt),
		TCPListenAddrs: ipsToTCPAddrs(addrs, extTLSConf.PortDNSCrypt),
		ProviderName:   rc.ProviderName,
	}, nil
}

// dnsEncryption contains different types of TLS encryption addresses.
type dnsEncryption struct {
	https string
	tls   string
	quic  string
}

// getDNSEncryption returns the TLS encryption addresses that AdGuard Home
// listens on.  extTLSConf must not be nil.
func getDNSEncryption(extTLSConf *aghtls.ExtendedTLSConfig) (de dnsEncryption) {
	if !extTLSConf.Enabled || extTLSConf.ServerName == "" {
		return dnsEncryption{}
	}

	hostname := extTLSConf.ServerName
	if extTLSConf.PortHTTPS != 0 {
		addr := hostname
		if p := extTLSConf.PortHTTPS; p != defaultPortHTTPS {
			addr = netutil.JoinHostPort(addr, p)
		}

		de.https = (&url.URL{
			Scheme: urlutil.SchemeHTTPS,
			Host:   addr,
			Path:   "/dns-query",
		}).String()
	}

	if p := extTLSConf.PortDNSOverTLS; p != 0 {
		de.tls = (&url.URL{
			Scheme: "tls",
			Host:   netutil.JoinHostPort(hostname, p),
		}).String()
	}

	if p := extTLSConf.PortDNSOverQUIC; p != 0 {
		de.quic = (&url.URL{
			Scheme: "quic",
			Host:   netutil.JoinHostPort(hostname, p),
		}).String()
	}

	return de
}

// startDNSServer starts the DNS server, clients container, filters, stats and
// the query log.
func startDNSServer(ctx context.Context) (err error) {
	config.RLock()
	defer config.RUnlock()

	if isRunning() {
		return fmt.Errorf("unable to start forwarding DNS server: Already running")
	}

	globalContext.filters.EnableFilters(false)

	err = globalContext.clients.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting clients container: %w", err)
	}

	err = globalContext.dnsServer.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting dns server: %w", err)
	}

	globalContext.filters.Start()
	globalContext.stats.Start()

	err = globalContext.queryLog.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting query log: %w", err)
	}

	return nil
}

// stopDNSServer stops the DNS server and closes all the DNS modules.  l must
// not be nil.
func stopDNSServer(ctx context.Context, l *slog.Logger) (err error) {
	closeSNIFilter(ctx, l)

	if !isRunning() {
		return nil
	}

	err = globalContext.dnsServer.Stop(ctx)
	if err != nil {
		return fmt.Errorf("stopping forwarding dns server: %w", err)
	}

	err = globalContext.clients.close(ctx)
	if err != nil {
		return fmt.Errorf("closing clients container: %w", err)
	}

	closeDNSServer(ctx, l)

	return nil
}

// closeDNSServer closes the DNS server and the modules it depends on.  l must
// not be nil.
func closeDNSServer(ctx context.Context, l *slog.Logger) {
	closeSNIFilter(ctx, l)

	// DNS forward module must be closed BEFORE stats or queryLog because it depends on them
	if globalContext.dnsServer != nil {
		globalContext.dnsServer.Close(ctx)
		globalContext.dnsServer = nil
	}

	if globalContext.filters != nil {
		globalContext.filters.Close()
	}

	if globalContext.stats != nil {
		err := globalContext.stats.Close()
		if err != nil {
			l.ErrorContext(ctx, "closing stats", slogutil.KeyError, err)
		}
	}

	if globalContext.queryLog != nil {
		err := globalContext.queryLog.Shutdown(ctx)
		if err != nil {
			l.ErrorContext(ctx, "closing query log", slogutil.KeyError, err)
		}
	}

	l.DebugContext(ctx, "all dns modules are closed")
}

// checkStatsAndQuerylogDirs checks and returns directory paths to store
// statistics and query log.
func checkStatsAndQuerylogDirs(
	conf *configuration,
	workDir string,
) (statsDir, querylogDir string, err error) {
	baseDir := filepath.Join(workDir, dataDir)

	statsDir = conf.Stats.DirPath
	if statsDir == "" {
		statsDir = baseDir
	} else {
		err = checkDir(statsDir)
		if err != nil {
			return "", "", fmt.Errorf("statistics: custom directory: %w", err)
		}
	}

	querylogDir = conf.QueryLog.DirPath
	if querylogDir == "" {
		querylogDir = baseDir
	} else {
		err = checkDir(querylogDir)
		if err != nil {
			return "", "", fmt.Errorf("querylog: custom directory: %w", err)
		}
	}

	return statsDir, querylogDir, nil
}

// checkDir checks if the path is a directory.  It's used to check for
// misconfiguration at startup.
func checkDir(path string) (err error) {
	var fi os.FileInfo
	if fi, err = os.Stat(path); err != nil {
		// Don't wrap the error, since it's informative enough as is.
		return err
	}

	if !fi.IsDir() {
		return fmt.Errorf("%q is not a directory", path)
	}

	return nil
}
