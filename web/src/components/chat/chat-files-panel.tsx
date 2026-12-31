"use client";

import { FolderOpen } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useProjectFileTree } from "@/hooks/use-project-file-tree";
import { triggerBlobDownload } from "@/lib/download";
import {
  createProjectFolder,
  deleteProjectEntry,
  downloadProjectFile,
  type FileChangeEvent,
  type FileEntry,
  type FileUploadResponse,
  fileChangeAffectsPath,
  fileParentPath,
  joinFilePath,
  renameProjectEntry,
  uploadProjectFiles,
  validateEntryName,
} from "@/lib/files";
import { errorMessage, isAbortError } from "@/lib/utils";
import { DeleteDialog, NewFolderDialog, RenameDialog } from "./file-action-dialogs";
import { FilePreviewPanel } from "./file-preview-panel";
import { FileTree } from "./file-tree";
import { FilesPanelToolbar, type FilesUploadState } from "./files-panel-toolbar";

export interface ChatFilesPanelProps {
  /** Current project id; null shows the "请先选择项目" state. */
  projectId: string | null;
  /** Current project name shown in the panel header. */
  projectName?: string | null;
}

/** In-chat project file panel: tree, preview, upload/download, mkdir/delete/rename and live refresh. */
export function ChatFilesPanel({ projectId, projectName }: ChatFilesPanelProps) {
  const [currentDir, setCurrentDir] = React.useState("");
  const [selectedFile, setSelectedFile] = React.useState<FileEntry | null>(null);
  const [previewStale, setPreviewStale] = React.useState(false);
  const [previewNonce, setPreviewNonce] = React.useState(0);
  const [downloadingPath, setDownloadingPath] = React.useState<string | null>(null);

  const [uploading, setUploading] = React.useState<FilesUploadState | null>(null);
  const [uploadResult, setUploadResult] = React.useState<FileUploadResponse | null>(null);
  const [uploadError, setUploadError] = React.useState<string | null>(null);
  const uploadAbortRef = React.useRef<AbortController | null>(null);

  const [folderDialogOpen, setFolderDialogOpen] = React.useState(false);
  const [folderName, setFolderName] = React.useState("");
  const [folderError, setFolderError] = React.useState<string | null>(null);
  const [creatingFolder, setCreatingFolder] = React.useState(false);
  const folderAbortRef = React.useRef<AbortController | null>(null);

  const [deleteTarget, setDeleteTarget] = React.useState<FileEntry | null>(null);
  const [deleteError, setDeleteError] = React.useState<string | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const deleteAbortRef = React.useRef<AbortController | null>(null);

  const [renameTarget, setRenameTarget] = React.useState<FileEntry | null>(null);
  const [renameName, setRenameName] = React.useState("");
  const [renameError, setRenameError] = React.useState<string | null>(null);
  const [renaming, setRenaming] = React.useState(false);
  const renameAbortRef = React.useRef<AbortController | null>(null);

  const mountedRef = React.useRef(true);
  const projectRef = React.useRef(projectId);
  projectRef.current = projectId;
  const selectedFileRef = React.useRef<FileEntry | null>(selectedFile);
  selectedFileRef.current = selectedFile;
  const downloadAbortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      uploadAbortRef.current?.abort();
      folderAbortRef.current?.abort();
      deleteAbortRef.current?.abort();
      renameAbortRef.current?.abort();
      downloadAbortRef.current?.abort();
    };
  }, []);

  // Switching projects resets navigation/preview/dialog state and aborts pending actions.
  // biome-ignore lint/correctness/useExhaustiveDependencies: projectId is the deliberate reset trigger
  React.useEffect(() => {
    uploadAbortRef.current?.abort();
    folderAbortRef.current?.abort();
    deleteAbortRef.current?.abort();
    renameAbortRef.current?.abort();
    downloadAbortRef.current?.abort();
    setCurrentDir("");
    setSelectedFile(null);
    setPreviewStale(false);
    setPreviewNonce(0);
    setDownloadingPath(null);
    setUploading(null);
    setUploadResult(null);
    setUploadError(null);
    setFolderDialogOpen(false);
    setFolderName("");
    setFolderError(null);
    setCreatingFolder(false);
    setDeleteTarget(null);
    setDeleteError(null);
    setDeleting(false);
    setRenameTarget(null);
    setRenameName("");
    setRenameError(null);
    setRenaming(false);
  }, [projectId]);

  const handleFileChange = React.useCallback((event: FileChangeEvent) => {
    const file = selectedFileRef.current;
    if (file && fileChangeAffectsPath(event, file.path)) setPreviewStale(true);
  }, []);

  const tree = useProjectFileTree({ projectId, onChange: handleFileChange });

  // If the current upload folder disappeared from a refreshed parent listing, fall back to root.
  React.useEffect(() => {
    if (!currentDir) return;
    const parentPath = fileParentPath(currentDir);
    const parent = tree.dirs[parentPath];
    if (parent?.loaded && !parent.entries.some((entry) => entry.path === currentDir && entry.kind === "dir")) {
      setCurrentDir("");
    }
  }, [currentDir, tree.dirs]);

  const projectLabel = projectName || tree.rootInfo?.projectName || (projectId ? "当前项目" : "未选择项目");
  const currentLabel = currentDir ? `/${currentDir}` : "/";

  const handleToggleDir = (entry: FileEntry) => {
    setCurrentDir(entry.path);
    tree.toggleDir(entry.path);
  };

  const handleOpenFile = (entry: FileEntry) => {
    setCurrentDir(fileParentPath(entry.path));
    setSelectedFile(entry);
    setPreviewStale(false);
    setPreviewNonce(0);
  };

  const handleBackToTree = () => {
    setSelectedFile(null);
    setPreviewStale(false);
  };

  const handleDownload = async (entry: FileEntry) => {
    if (!projectId || downloadingPath) return;
    downloadAbortRef.current?.abort();
    const controller = new AbortController();
    downloadAbortRef.current = controller;
    setDownloadingPath(entry.path);
    try {
      const file = await downloadProjectFile(projectId, entry.path, controller.signal);
      if (!mountedRef.current || controller.signal.aborted) return;
      triggerBlobDownload(file.blob, file.filename);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      toast.error("下载文件失败", { description: errorMessage(err) });
    } finally {
      if (mountedRef.current && downloadAbortRef.current === controller) {
        downloadAbortRef.current = null;
        setDownloadingPath(null);
      }
    }
  };

  const handleUploadFiles = async (files: File[]) => {
    if (!projectId || files.length === 0) return;
    const targetDir = currentDir;
    uploadAbortRef.current?.abort();
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    setUploading({ names: files.map((file) => file.name), percent: 0 });
    setUploadResult(null);
    setUploadError(null);
    try {
      const result = await uploadProjectFiles(projectId, targetDir, files, {
        signal: controller.signal,
        onProgress: (percent) => {
          if (!mountedRef.current || controller.signal.aborted) return;
          setUploading((prev) => (prev ? { ...prev, percent } : prev));
        },
      });
      if (!mountedRef.current || controller.signal.aborted || projectRef.current !== projectId) return;
      setUploadResult(result);
      if (result.failed > 0) {
        const failedText = result.files
          .filter((item) => !item.ok)
          .map((item) => `${item.name}：${item.error || "上传失败"}`)
          .join("；");
        toast.warning(`上传完成：成功 ${result.uploaded} 个，失败 ${result.failed} 个`, {
          description: failedText || undefined,
        });
      } else {
        toast.success(`已上传 ${result.uploaded} 个文件`, {
          description: `目标目录：${targetDir ? `/${targetDir}` : "/"}`,
        });
      }
      await tree.refreshTree();
      if (targetDir) await tree.loadDir(targetDir, true);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      setUploadError(errorMessage(err));
      toast.error("上传文件失败", { description: errorMessage(err) });
    } finally {
      if (uploadAbortRef.current === controller) uploadAbortRef.current = null;
      if (mountedRef.current && !controller.signal.aborted) setUploading(null);
    }
  };

  const openNewFolderDialog = () => {
    setFolderName("");
    setFolderError(null);
    setFolderDialogOpen(true);
  };

  const handleCreateFolder = async () => {
    if (!projectId || creatingFolder) return;
    const validation = validateEntryName(folderName, "dir");
    if (validation) {
      setFolderError(validation);
      return;
    }
    const name = folderName.trim();
    const targetPath = joinFilePath(currentDir, name);
    folderAbortRef.current?.abort();
    const controller = new AbortController();
    folderAbortRef.current = controller;
    setCreatingFolder(true);
    setFolderError(null);
    try {
      await createProjectFolder(projectId, targetPath, null, controller.signal);
      if (!mountedRef.current || controller.signal.aborted) return;
      setFolderDialogOpen(false);
      toast.success("文件夹已创建", { description: targetPath });
      await tree.refreshTree();
      await tree.loadDir(currentDir, true);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      setFolderError(errorMessage(err));
    } finally {
      if (folderAbortRef.current === controller) folderAbortRef.current = null;
      if (mountedRef.current && !controller.signal.aborted) setCreatingFolder(false);
    }
  };

  const handleConfirmDelete = async () => {
    const target = deleteTarget;
    if (!projectId || !target || deleting) return;
    deleteAbortRef.current?.abort();
    const controller = new AbortController();
    deleteAbortRef.current = controller;
    setDeleting(true);
    setDeleteError(null);
    try {
      await deleteProjectEntry(projectId, target.path, null, controller.signal);
      if (!mountedRef.current || controller.signal.aborted) return;
      setDeleteTarget(null);
      toast.success(target.kind === "dir" ? "文件夹已删除" : "文件已删除", { description: target.path });
      const affectedPrefix = target.kind === "dir" ? `${target.path}/` : "";
      const viewed = selectedFileRef.current;
      if (viewed && (viewed.path === target.path || (affectedPrefix && viewed.path.startsWith(affectedPrefix)))) {
        setSelectedFile(null);
        setPreviewStale(false);
      }
      if (currentDir === target.path || (affectedPrefix && currentDir.startsWith(affectedPrefix))) {
        setCurrentDir(fileParentPath(target.path));
      }
      tree.forgetPath(target.path);
      await tree.refreshTree();
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      setDeleteError(errorMessage(err));
    } finally {
      if (deleteAbortRef.current === controller) deleteAbortRef.current = null;
      if (mountedRef.current && !controller.signal.aborted) setDeleting(false);
    }
  };

  const openRenameDialog = (entry: FileEntry) => {
    setRenameTarget(entry);
    setRenameName(entry.name);
    setRenameError(null);
  };

  const handleConfirmRename = async () => {
    const target = renameTarget;
    if (!projectId || !target || renaming) return;
    const validation = validateEntryName(renameName, target.kind);
    if (validation) {
      setRenameError(validation);
      return;
    }
    const newName = renameName.trim();
    if (newName === target.name) {
      setRenameTarget(null);
      return;
    }
    const oldPrefix = target.kind === "dir" ? `${target.path}/` : "";
    const newPath = joinFilePath(fileParentPath(target.path), newName);
    renameAbortRef.current?.abort();
    const controller = new AbortController();
    renameAbortRef.current = controller;
    setRenaming(true);
    setRenameError(null);
    try {
      await renameProjectEntry(projectId, target.path, newName, controller.signal);
      if (!mountedRef.current || controller.signal.aborted) return;
      setRenameTarget(null);
      toast.success("重命名成功", { description: `${target.path} → ${newPath}` });
      const viewed = selectedFileRef.current;
      if (viewed) {
        if (viewed.path === target.path) {
          setSelectedFile({ ...viewed, name: newName, path: newPath });
          setPreviewStale(false);
        } else if (oldPrefix && viewed.path.startsWith(oldPrefix)) {
          setSelectedFile(null);
          setPreviewStale(false);
        }
      }
      if (currentDir === target.path) setCurrentDir(newPath);
      else if (oldPrefix && currentDir.startsWith(oldPrefix)) {
        setCurrentDir(`${newPath}${currentDir.slice(target.path.length)}`);
      }
      tree.forgetPath(target.path);
      await tree.refreshTree();
      await tree.loadDir(fileParentPath(target.path), true);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      setRenameError(errorMessage(err));
    } finally {
      if (renameAbortRef.current === controller) renameAbortRef.current = null;
      if (mountedRef.current && !controller.signal.aborted) setRenaming(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-background text-foreground" data-testid="chat-files-panel">
      <FilesPanelToolbar
        projectId={projectId}
        projectLabel={projectLabel}
        currentLabel={currentLabel}
        refreshing={tree.refreshing}
        uploading={uploading}
        uploadResult={uploadResult}
        uploadError={uploadError}
        onRefresh={() => void tree.refreshTree()}
        onUploadFiles={(files) => void handleUploadFiles(files)}
        onNewFolder={openNewFolderDialog}
        onDismissUploadResult={() => setUploadResult(null)}
      />

      {!projectId ? (
        <div
          className="flex flex-1 flex-col items-center justify-center gap-2 px-6 text-center"
          data-testid="files-panel-no-project"
        >
          <FolderOpen className="size-icon-lg text-muted-foreground/60" aria-hidden="true" />
          <p className="text-sm font-medium">请先选择项目</p>
          <p className="text-xs leading-relaxed text-muted-foreground">
            选择项目后，这里会显示项目工作目录的文件树与文件预览。
          </p>
        </div>
      ) : selectedFile ? (
        <FilePreviewPanel
          projectId={projectId}
          entry={selectedFile}
          stale={previewStale}
          reloadNonce={previewNonce}
          downloading={downloadingPath === selectedFile.path}
          onReload={() => {
            setPreviewStale(false);
            setPreviewNonce((value) => value + 1);
          }}
          onBack={handleBackToTree}
          onDownload={(entry) => void handleDownload(entry)}
        />
      ) : (
        <div className="scrollbar-thin min-h-0 flex-1 overflow-y-auto p-2" data-testid="files-panel-tree-scroll">
          <FileTree
            dirs={tree.dirs}
            expanded={tree.expanded}
            currentDir={currentDir}
            downloadingPath={downloadingPath}
            onToggleDir={handleToggleDir}
            onOpenFile={handleOpenFile}
            onDownload={(entry) => void handleDownload(entry)}
            onRename={openRenameDialog}
            onDelete={(entry) => {
              setDeleteError(null);
              setDeleteTarget(entry);
            }}
            onRetryDir={(path) => void tree.loadDir(path)}
          />
        </div>
      )}

      <NewFolderDialog
        open={folderDialogOpen}
        currentLabel={currentLabel}
        name={folderName}
        error={folderError}
        busy={creatingFolder}
        onOpenChange={(next) => {
          if (!next) {
            setFolderDialogOpen(false);
            setFolderError(null);
          } else {
            setFolderDialogOpen(true);
          }
        }}
        onNameChange={(value) => {
          setFolderName(value);
          if (folderError) setFolderError(null);
        }}
        onConfirm={() => void handleCreateFolder()}
      />
      <RenameDialog
        target={renameTarget}
        name={renameName}
        error={renameError}
        busy={renaming}
        onOpenChange={(next) => {
          if (!next) {
            setRenameTarget(null);
            setRenameError(null);
          }
        }}
        onNameChange={(value) => {
          setRenameName(value);
          if (renameError) setRenameError(null);
        }}
        onConfirm={() => void handleConfirmRename()}
      />
      <DeleteDialog
        target={deleteTarget}
        error={deleteError}
        busy={deleting}
        onOpenChange={(next) => {
          if (!next) {
            setDeleteTarget(null);
            setDeleteError(null);
          }
        }}
        onConfirm={() => void handleConfirmDelete()}
      />
    </div>
  );
}
