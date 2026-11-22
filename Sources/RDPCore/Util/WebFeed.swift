import Foundation

/// The RemoteApp and Desktop Connections web feed (MS-TSWP 2.2.1), as read by Windows
/// "RemoteApp and Desktop Connections" and by Windows App's "Add Workspace".
public enum WebFeed {
    public static let namespace = "http://schemas.microsoft.com/ts/2007/05/tswf"

    public struct Resource: Equatable {
        public var id: String
        public var alias: String
        public var title: String
        /// "RemoteApp" or "Desktop".
        public var type: String
        /// Icon URL without the extension; the feed lists `<base>.ico` and `<base>_NxN.png`.
        public var iconBase: String
        public var rdpURL: String
        public init(id: String, alias: String, title: String, type: String, iconBase: String, rdpURL: String) {
            self.id = id; self.alias = alias; self.title = title; self.type = type; self.iconBase = iconBase; self.rdpURL = rdpURL
        }
    }

    /// PNG sizes listed in the feed (and packed into the .ico).
    public static let pngSizes = [16, 32, 48, 64, 256]

    /// "2.0" when the client's Accept header asks for schema 2.0 or later, else "1.1" (MS-TSWP 2.2.5).
    public static func schemaVersion(accept: String?) -> String {
        guard let accept, let r = accept.range(of: "radc_schema_version=") else { return "1.1" }
        let v = Double(accept[r.upperBound...].prefix { "0123456789.".contains($0) }) ?? 0
        return v >= 2.0 ? "2.0" : "1.1"
    }

    public static func contentType(schema: String) -> String {
        schema == "2.0" ? "application/x-msts-radc+xml; charset=utf-8" : "text/xml; charset=utf-8"
    }

    public static func timestamp(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
        return f.string(from: d)
    }

    public static func xml(schema: String, publisherID: String, publisherName: String, terminalServer: String,
                           updated: Date, now: Date, resources: [Resource]) -> String {
        let e = HTML.escape
        let v2 = schema == "2.0"
        let up = timestamp(updated)
        var x = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
        x += "<ResourceCollection PubDate=\"\(timestamp(now))\" SchemaVersion=\"\(schema)\""
        if v2 { x += " SupportsReconnect=\"false\"" }
        x += " xmlns=\"\(namespace)\">\r\n"
        x += "<Publisher LastUpdated=\"\(up)\" Name=\"\(e(publisherName))\" ID=\"\(e(publisherID))\" Description=\"\">\r\n<Resources>\r\n"
        for r in resources {
            x += "<Resource ID=\"\(e(r.id))\" Alias=\"\(e(r.alias))\" Title=\"\(e(r.title))\" LastUpdated=\"\(up)\" Type=\"\(r.type)\">\r\n"
            x += "<Icons>\r\n<IconRaw FileType=\"Ico\" FileURL=\"\(e(r.iconBase)).ico\" />\r\n"
            for s in pngSizes {
                x += "<Icon\(s) Dimensions=\"\(s)x\(s)\" FileType=\"Png\" FileURL=\"\(e(r.iconBase))_\(s)x\(s).png\" />\r\n"
            }
            x += "</Icons>\r\n<FileExtensions />\r\n"
            if v2 { x += "<Folders><Folder Name=\"/\" /></Folders>\r\n" }
            x += "<HostingTerminalServers>\r\n<HostingTerminalServer>\r\n"
            x += "<ResourceFile FileExtension=\".rdp\" URL=\"\(e(r.rdpURL))\" />\r\n"
            x += "<TerminalServerRef Ref=\"\(e(terminalServer))\" />\r\n"
            x += "</HostingTerminalServer>\r\n</HostingTerminalServers>\r\n</Resource>\r\n"
        }
        x += "</Resources>\r\n<TerminalServers>\r\n"
        x += "<TerminalServer ID=\"\(e(terminalServer))\" Name=\"\(e(terminalServer))\" LastUpdated=\"\(up)\" />\r\n"
        x += "</TerminalServers>\r\n</Publisher>\r\n</ResourceCollection>\r\n"
        return x
    }
}

/// Windows .ico files holding PNG images (supported since Windows Vista).
public enum ICO {
    public static func build(_ images: [(size: Int, png: [UInt8])]) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(0); w.u16le(1); w.u16le(UInt16(images.count))
        var offset = 6 + 16 * images.count
        for img in images {
            let dim = UInt8(img.size >= 256 ? 0 : img.size)
            w.u8(dim); w.u8(dim); w.u8(0); w.u8(0)
            w.u16le(1); w.u16le(32)
            w.u32le(UInt32(img.png.count)); w.u32le(UInt32(offset))
            offset += img.png.count
        }
        for img in images { w.append(img.png) }
        return w.bytes
    }
}
