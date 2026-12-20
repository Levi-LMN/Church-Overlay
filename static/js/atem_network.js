function serverDescription(data) {
    return ({Local:'Local server', Hosted:'Hosted server',
        Unknown:'Server location unknown'})[data.server] || data.status;
}

function networkHelp(data) {
    if (!data.server || data.connected) return '';
    const setup = data.status === 'Setup needed' ? 'Set the ATEM address in Admin. ' : 'No ATEM response yet. ';
    if (data.server === 'Hosted') return setup + 'This hosted server needs a private route to the ATEM. Use the church PC server or connect the host by VPN.';
    if (data.server === 'Unknown') return setup + 'The server needs access to the ATEM network. If hosted, use a private network route or run Start Production on the church PC.';
    return setup + 'Check the switcher IP and Ethernet connection on the church network.';
}
