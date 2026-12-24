/** Turning a drop or a folder choice into a list of uploads. */

export interface Pending { file: File; folder: string }  // folder: '' or 'Holiday/Day 1'

/** Files from <input type="file">, with their folder when a folder was chosen. */
export function fromInput(files: FileList | File[]): Pending[] {
  return Array.from(files).map((file) => {
    const parts = (file.webkitRelativePath || file.name).split('/')
    return { file, folder: parts.slice(0, -1).join('/') }
  })
}

/** Files from a drop, looking inside dropped folders. The browser empties a drop as soon as
 *  its handler returns, so the entries are taken before anything is awaited. */
export async function fromDrop(data: DataTransfer): Promise<Pending[]> {
  const entries = Array.from(data.items ?? [])
    .map((item) => item.webkitGetAsEntry?.() ?? null)
    .filter((e): e is FileSystemEntry => e !== null)
  if (entries.length === 0) return fromInput(data.files)
  const out: Pending[] = []
  for (const entry of entries) await walk(entry, '', out)
  return out
}

async function walk(entry: FileSystemEntry, folder: string, out: Pending[]): Promise<void> {
  if (entry.isFile) {
    const file = await new Promise<File>((ok, no) => (entry as FileSystemFileEntry).file(ok, no))
    out.push({ file, folder })
    return
  }
  const here = folder ? `${folder}/${entry.name}` : entry.name
  const reader = (entry as FileSystemDirectoryEntry).createReader()
  for (;;) {  // a reader hands out at most 100 entries at a time
    const batch = await new Promise<FileSystemEntry[]>((ok, no) => reader.readEntries(ok, no))
    if (batch.length === 0) return
    for (const child of batch) await walk(child, here, out)
  }
}

/** Every folder that has to exist, parents before children. */
export function foldersFor(items: Pending[]): string[] {
  const all = new Set<string>()
  for (const { folder } of items) {
    const parts = folder.split('/').filter(Boolean)
    parts.forEach((_, i) => all.add(parts.slice(0, i + 1).join('/')))
  }
  return [...all].sort((a, b) => a.split('/').length - b.split('/').length || a.localeCompare(b))
}

/** Makes the folders; one that is already there is used as it is. */
export async function makeFolders(
  base: string, items: Pending[], mkdir: (parent: string, name: string) => Promise<unknown>,
): Promise<void> {
  for (const folder of foldersFor(items)) {
    const at = folder.lastIndexOf('/')
    try {
      await mkdir(at < 0 ? base : `${base}/${folder.slice(0, at)}`, folder.slice(at + 1))
    } catch (e) {
      if (!(e instanceof Error && e.message.includes('already exists'))) throw e
    }
  }
}
