import Panel from "../components/Panel.jsx";
import NoScan from "../components/NoScan.jsx";
import ProblemCard from "../components/ProblemCard.jsx";
import SeverityLabel from "../components/SeverityLabel.jsx";
import { deviceLabel, deviceTypeLabel, deviceTypeReason, worstSeverity } from "../format.js";

// A table of all devices (most risky first). Clicking "Details" shows one device.
export default function DevicesPage({ t, lang, scan, explanations, goTo, selectedDevice, setSelectedDevice, localIp }) {
  if (!scan) {
    return (
      <>
        <h1 className="page-title">{t.menuDevices}</h1>
        <NoScan t={t} goTo={goTo} />
      </>
    );
  }

  const device = scan.devices.find((d) => d.ip === selectedDevice);
  if (device) {
    return (
      <DeviceDetails
        device={device}
        t={t}
        lang={lang}
        explanations={explanations}
        localIp={localIp}
        onBack={() => setSelectedDevice(null)}
      />
    );
  }

  return (
    <>
      <h1 className="page-title">{t.devicesTitle}</h1>
      <p>{t.devicesIntro}</p>

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{t.device}</th>
              <th scope="col">{t.deviceType}</th>
              <th scope="col">{t.ipAddress}</th>
              <th scope="col">{t.problems}</th>
              <th scope="col">{t.riskPoints}</th>
              <th scope="col">
                <span className="visually-hidden">{t.details}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {scan.devices.map((d) => {
              const worst = worstSeverity(d.findings);
              return (
                <tr key={d.ip}>
                  <td>{d.hostname || d.vendor || t.unknownDevice}</td>
                  <td>{deviceTypeLabel(d, t)}</td>
                  <td>{d.ip}</td>
                  <td>
                    {worst ? (
                      <>
                        <SeverityLabel severity={worst} t={t} /> ({d.findings.length})
                      </>
                    ) : (
                      t.noProblems
                    )}
                  </td>
                  <td>{d.risk_points}</td>
                  <td>
                    <button type="button" className="button" onClick={() => setSelectedDevice(d.ip)}>
                      {t.details}
                      <span className="visually-hidden"> {d.ip}</span>
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}

function DeviceDetails({ device, t, lang, explanations, localIp, onBack }) {
  return (
    <>
      <button type="button" className="button" onClick={onBack}>
        {t.back}
      </button>
      <h1 className="page-title">{deviceLabel(device, t)}</h1>

      <Panel title={t.deviceDetailsTitle}>
        <table className="info-table">
          <tbody>
            <tr>
              <th scope="row">{t.name}</th>
              <td>{device.hostname || t.unknownDevice}</td>
            </tr>
            <tr>
              <th scope="row">{t.deviceType}</th>
              <td>{deviceTypeLabel(device, t)}</td>
            </tr>
            <tr>
              <th scope="row">{t.deviceTypeWhy}</th>
              {/* Hostnames come from the scan file: untrusted, shown as plain text. */}
              <td>{deviceTypeReason(device, t) || t.deviceTypeNoClue}</td>
            </tr>
            <tr>
              <th scope="row">{t.maker}</th>
              <td>{device.vendor || "-"}</td>
            </tr>
            <tr>
              <th scope="row">{t.ipAddress}</th>
              <td>{device.ip}</td>
            </tr>
            <tr>
              <th scope="row">{t.macAddress}</th>
              <td>{device.mac_masked || "-"}</td>
            </tr>
            <tr>
              <th scope="row">{t.riskPoints}</th>
              <td>{device.risk_points}</td>
            </tr>
          </tbody>
        </table>
      </Panel>

      <Panel title={t.portsTitle}>
        {device.open_ports === null && <p>{t.portsUnknown}</p>}
        {device.open_ports !== null && device.open_ports.length === 0 && <p>{t.noOpenPorts}</p>}
        {device.open_ports !== null && device.open_ports.length > 0 && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.port}</th>
                  <th scope="col">{t.service}</th>
                  <th scope="col">{t.software}</th>
                </tr>
              </thead>
              <tbody>
                {device.open_ports.map((p) => (
                  <tr key={`${p.protocol}-${p.port}`}>
                    <td>
                      {p.port}/{p.protocol}
                    </td>
                    <td>{p.service || "-"}</td>
                    <td>{[p.product, p.version].filter(Boolean).join(" ") || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel title={t.problems}>
        {device.findings.length === 0 && <p>{t.noProblems}</p>}
        {device.findings.map((f) => (
          <ProblemCard
            key={`${f.code}-${f.port}`}
            finding={f}
            t={t}
            lang={lang}
            explanations={explanations}
            localIp={localIp}
          />
        ))}
      </Panel>
    </>
  );
}
