package com.kinnara.kecakplugins.digitalsignature.element;

import com.kinnara.kecakplugins.digitalsignature.exception.DigitalCertificateException;
import com.kinnara.kecakplugins.digitalsignature.util.PKCS12Utils;
import com.kinnarastudio.commons.Try;
import com.kinnarastudio.commons.jsonstream.JSONStream;
import org.bouncycastle.operator.OperatorCreationException;
import org.joget.apps.app.service.AppUtil;
import org.joget.apps.form.model.Form;
import org.joget.apps.form.model.FormData;
import org.joget.apps.form.model.FormRow;
import org.joget.apps.form.model.FormRowSet;
import org.joget.apps.form.service.FormUtil;
import org.joget.commons.util.FileManager;
import org.joget.commons.util.LogUtil;
import org.joget.directory.model.Department;
import org.joget.directory.model.Employment;
import org.joget.directory.model.Organization;
import org.joget.directory.model.User;
import org.joget.directory.model.service.ExtDirectoryManager;
import org.joget.plugin.base.PluginManager;
import org.joget.workflow.model.WorkflowActivity;
import org.joget.workflow.model.service.WorkflowManager;
import org.joget.workflow.util.WorkflowUtil;
import org.json.JSONArray;
import org.json.JSONException;
import org.springframework.util.ResourceUtils;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.security.KeyPair;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.text.ParseException;
import java.util.*;
import java.util.stream.Stream;

import org.apache.pdfbox.multipdf.PDFMergerUtility;


/**
 * Upload and sign file
 */
public class PdfMerge extends org.joget.apps.form.lib.FileUpload {

    public final static String PATH_FORMUPLOADS = "wflow/app_formuploads/";

@Override
public FormRowSet formatData(FormData formData) {
    // 1. Let Joget process the files natively first
    FormRowSet rowSet = super.formatData(formData);
    if (rowSet == null || rowSet.isEmpty()) {
        return rowSet;
    }

    String paramName = FormUtil.getElementParameterName(this);
    String elementId = this.getPropertyString(FormUtil.PROPERTY_ID);
    if (elementId == null || elementId.trim().isEmpty()) {
        elementId = paramName;
    }

    FormRow row = rowSet.get(0);
    String recordId = row.getId();
    if (recordId == null || recordId.trim().isEmpty()) {
        recordId = formData.getPrimaryKeyValue();
    }

    Form form = FormUtil.findRootForm(this);

    // 2. Extract the submitted file list references
    String[] fileNames = FormUtil.getElementPropertyValues(this, formData);

    if (fileNames == null || fileNames.length == 0) {
        String filesPathValue = row.getProperty(elementId);
        if (filesPathValue == null || filesPathValue.trim().isEmpty()) {
            filesPathValue = row.getProperty(paramName);
        }
        if (filesPathValue != null && !filesPathValue.trim().isEmpty()) {
            fileNames = filesPathValue.split(";");
        }
    } else if (fileNames.length == 1 && fileNames[0].contains(";")) {
        fileNames = fileNames[0].split(";");
    }

    if (fileNames != null && fileNames.length > 1) {
        java.util.List<File> physicalFiles = new java.util.ArrayList<File>();

        // Intercept files in flight via active HTTP Request wrapper if present
        javax.servlet.http.HttpServletRequest request = org.joget.workflow.util.WorkflowUtil.getHttpServletRequest();

        for (String fileName : fileNames) {
            if (fileName == null) continue;
            fileName = fileName.trim();
            if (fileName.isEmpty()) continue;

            File resolvedFile = null;

            // Step A: Check active HTTP multipart stream (with relaxed fuzzy name matching)
            if (request instanceof org.springframework.web.multipart.MultipartHttpServletRequest) {
                org.springframework.web.multipart.MultipartHttpServletRequest multipartRequest =
                        (org.springframework.web.multipart.MultipartHttpServletRequest) request;

                for (org.springframework.web.multipart.MultipartFile mpFile : multipartRequest.getFileMap().values()) {
                    String origName = mpFile.getOriginalFilename();
                    if (origName != null && isFilenameMatch(origName.trim(), fileName)) {
                        try {
                            File tFile = File.createTempFile("joget_merge_", "_" + fileName);
                            mpFile.transferTo(tFile);
                            resolvedFile = tFile;
                            LogUtil.info(getClassName(), "File found in multipart stream: " + origName);
                        } catch (Exception e) {
                            LogUtil.error(getClassName(), e, "Error writing multipart stream to disk");
                        }
                        break;
                    }
                }
            }

            // Step B: Multi-tier file system lookup
            if (resolvedFile == null) {
                resolvedFile = findPhysicalFile(fileName, form, recordId, elementId);
            }

            if (resolvedFile != null && resolvedFile.exists()) {
                LogUtil.info(getClassName(), "MATCH FOUND: " + resolvedFile.getAbsolutePath());
                physicalFiles.add(resolvedFile);
            } else {
                LogUtil.info(getClassName(), "CRITICAL: Could not resolve physical file path for reference: " + fileName);
            }
        }

        LogUtil.info(getClassName(), "Total matching files located for merge execution: " + physicalFiles.size());

        // 3. Merge Execution
        if (physicalFiles.size() > 1) {
            try {
                org.apache.pdfbox.multipdf.PDFMergerUtility pdfMerger = new org.apache.pdfbox.multipdf.PDFMergerUtility();
                for (File f : physicalFiles) {
                    pdfMerger.addSource(f);
                }

                String mergedFileName = "merged_" + System.currentTimeMillis() + ".pdf";

                // RESOLUTION FIX 1: Use Joget's core FileUtil to automatically compute the exact destination folder
                String destinationPath = org.joget.apps.form.service.FileUtil.getUploadPath(form, recordId);
                File destinationDir = new File(destinationPath);
                if (!destinationDir.exists()) {
                    destinationDir.mkdirs();
                }

                File destinationFile = new File(destinationDir, mergedFileName);
                pdfMerger.setDestinationFileName(destinationFile.getAbsolutePath());

                pdfMerger.mergeDocuments(org.apache.pdfbox.io.MemoryUsageSetting.setupMainMemoryOnly());
                LogUtil.info(getClassName(), "PDF Merge successful! Saved to native path: " + destinationFile.getAbsolutePath());

                // RESOLUTION FIX 2: Set the row properties under both the Element ID and parameter name
                // This guarantees the database record column saves the data so security verification passes.
                row.setProperty(elementId, mergedFileName);
                row.setProperty(paramName, mergedFileName);
                formData.addRequestParameterValues(paramName, new String[]{mergedFileName});
                formData.addRequestParameterValues(elementId, new String[]{mergedFileName});

            } catch (Exception e) {
                LogUtil.error(getClassName(), e, "Error during PDF merging operations: " + e.getMessage());
                formData.addFileError(paramName, "PDF Merge failed: " + e.getMessage());
                return null;
            }
        }
    }

    return rowSet;
}

    /**
     * Multi-Tier Path Discovery Engine with native directory mapping
     */
    private File findPhysicalFile(String fileRef, Form form, String recordId, String fieldId) {
        String cleanFileName = fileRef;
        if (cleanFileName.contains("/") || cleanFileName.contains("\\")) {
            cleanFileName = new File(cleanFileName).getName();
        }

        // Tier 1: Relative Path Lookups
        try {
            File f = FileManager.getFileByPath(fileRef);
            if (f != null && f.exists() && f.isFile()) return f;
        } catch (Exception e) {}

        try {
            File f = FileManager.getFileByPath(cleanFileName);
            if (f != null && f.exists() && f.isFile()) return f;
        } catch (Exception e) {}

        // Tier 2: Permanent Storage Lookups via native Joget routing paths
        if (form != null && recordId != null && !recordId.isEmpty()) {
            try {
                String basePermPath = org.joget.apps.form.service.FileUtil.getUploadPath(form, recordId);
                File recordFolder = new File(basePermPath);

                // Layout A (Standard App Form Upload Root)
                File pathA = new File(recordFolder, cleanFileName);
                if (pathA.exists() && pathA.isFile()) return pathA;

                // Layout B (Plugin Subfolder Layout)
                if (fieldId != null && !fieldId.isEmpty()) {
                    File pathB = new File(recordFolder, fieldId + File.separator + cleanFileName);
                    if (pathB.exists() && pathB.isFile()) return pathB;
                }

                // Layout C (Deep Search permanent folder using fuzzy name matcher rules)
                if (recordFolder.exists() && recordFolder.isDirectory()) {
                    File found = scanForFileMatchesInDir(recordFolder, cleanFileName);
                    if (found != null) return found;
                }
            } catch (Exception e) {}
        }

        // Tier 3: Chronological Scan across correct Temp Directory Tree root
        try {
            File tempDirBase = new File(FileManager.getBaseDirectory(), "temp");
            if (!tempDirBase.exists() || !tempDirBase.isDirectory()) {
                tempDirBase = new File(FileManager.getBaseDirectory());
            }

            if (tempDirBase.exists() && tempDirBase.isDirectory()) {
                java.util.List<File> matches = new java.util.ArrayList<File>();
                scanForFileMatches(tempDirBase, cleanFileName, matches);

                if (!matches.isEmpty()) {
                    java.util.Collections.sort(matches, new java.util.Comparator<File>() {
                        @Override
                        public int compare(File f1, File f2) {
                            return Long.compare(f2.lastModified(), f1.lastModified());
                        }
                    });
                    return matches.get(0);
                }
            }
        } catch (Exception e) {}

        return null;
    }

    private File scanForFileMatchesInDir(File dir, String targetName) {
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) {
                if (f.isFile() && isFilenameMatch(f.getName(), targetName)) {
                    return f;
                } else if (f.isDirectory()) {
                    File subMatch = scanForFileMatchesInDir(f, targetName);
                    if (subMatch != null) return subMatch;
                }
            }
        }
        return null;
    }

    private void scanForFileMatches(File dir, String targetName, java.util.List<File> matches) {
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) {
                if (f.isDirectory()) {
                    scanForFileMatches(f, targetName, matches);
                } else if (f.isFile() && isFilenameMatch(f.getName(), targetName)) {
                    matches.add(f);
                }
            }
        }
    }

    private boolean isFilenameMatch(String diskFileName, String targetName) {
        if (diskFileName.equals(targetName)) return true;
        if (diskFileName.equalsIgnoreCase(targetName)) return true;

        String normDisk = diskFileName.replaceAll("[^a-zA-Z0-9]", "").toLowerCase();
        String normTarget = targetName.replaceAll("[^a-zA-Z0-9]", "").toLowerCase();
        return normDisk.equals(normTarget);
    }


    protected String getOrganizationalUnit() {
        final String propValue = getPropertyString("organizationalUnit");
        if (!propValue.isEmpty()) {
            return propValue;
        }

        final ExtDirectoryManager directoryManager = (ExtDirectoryManager) AppUtil.getApplicationContext().getBean("directoryManager");

        final String username = WorkflowUtil.getCurrentUsername();
        final User user = directoryManager.getUserById(username);
        final Set<Employment> employments = (Set<Employment>) user.getEmployments();

        return Optional.ofNullable(employments)
                .map(Collection::stream)
                .orElseGet(Stream::empty)
                .map(Employment::getDepartment)
                .filter(Objects::nonNull)
                .map(Department::getName)
                .filter(Objects::nonNull)
                .findFirst()
                .orElse("");
    }

    protected String getOrganization() {
        final String propValue = getPropertyString("organization");
        if (!propValue.isEmpty()) {
            return propValue;
        }

        final ExtDirectoryManager directoryManager = (ExtDirectoryManager) AppUtil.getApplicationContext().getBean("directoryManager");

        final String orgId = WorkflowUtil.getCurrentUserOrgId();
        return Optional.of(orgId)
                .map(directoryManager::getOrganization)
                .map(Organization::getName)
                .orElse("");
    }

    @Override
    public String getName() {
        return "PDF Merge";
    }

    @Override
    public String getVersion() {
        PluginManager pluginManager = (PluginManager) AppUtil.getApplicationContext().getBean("pluginManager");
        ResourceBundle resourceBundle = pluginManager.getPluginMessageBundle(getClassName(), "/message/BuildNumber");
        return resourceBundle.getString("buildNumber");
    }

    @Override
    public String getDescription() {
        return getClass().getPackage().getImplementationTitle();
    }

    @Override
    public String getLabel() {
        return getName();
    }

    @Override
    public String getClassName() {
        return getClass().getName();
    }


    @Override
    public String getPropertyOptions() {
        try {
            JSONArray currentPluginProperties = new JSONArray(AppUtil.readPluginResource(getClassName(), "/properties/PdfMerge.json", null, true, "/messages/DigitalCertificate"));
            JSONArray parentPluginProperties = new JSONArray(super.getPropertyOptions());

            // merge with parent's plugin properties
            JSONStream.of(currentPluginProperties, Try.onBiFunction(JSONArray::getJSONObject))
                    .forEach(parentPluginProperties::put);

            return parentPluginProperties.toString().replace("\"", "'");
        } catch (JSONException e) {
            LogUtil.error(getClassName(), e, e.getMessage());
            return super.getPropertyOptions();
        }
    }
}
