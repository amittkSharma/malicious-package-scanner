export type OsvScannerPin = {
    asset: string;
    sha256: string;
};
export declare const OSV_SCANNER_VERSION = "2.6.0";
/** Keyed by `${process.platform}-${process.arch}`. */
export declare const OSV_SCANNER_PINS: Readonly<Record<string, OsvScannerPin>>;
