from yaspin import yaspin
from yaspin.spinners import Spinners

from bogrod.util import wait


class SBOMAggregator:
    """
    A base class for SBOM aggregators

    Args:
        report_timeout (int): the maximum time to wait for the report to complete in seconds
        report_interval (int): the time to wait between checking the report status in seconds
    """

    def __init__(self, *args, report_timeout=None, report_interval=None):
        self.report_timeout = int(report_timeout or 300)
        self.report_interval = int(report_interval or 10)

    def upload_sbom(self, projectpath, sbompath, **kwargs):
        raise NotImplementedError

    def get_report(self, sbomID, projectpath=None):
        """

        Args:
            sbomID (str): the sbom ID
            projectpath (str): the project path to associate with the SBOM (company/component)

        Returns:
            dict: the report data
        """
        raise NotImplementedError

    def submit(self, projectpath, sbompath, tentative=False, timeout=None, interval=None):
        """

        Args:
            projectpath (str): the project path to associate with the SBOM (e.g. company/component)
            sbompath (str): the path to the SBOM file
            tentative (bool): whether to upload the SBOM as a tentative report
            timeout (int): the maximum time to wait for the report to complete
            interval (int): the time to wait between checking the report status
        """
        sbomID = self.upload_sbom(projectpath, sbompath, tentative=tentative)
        return self.check_report(sbomID, projectpath=projectpath, timeout=timeout, interval=interval)

    def check_report(self, sbomID, projectpath=None, timeout=None, interval=None):
        report = None
        timeout = timeout or self.report_timeout
        interval = interval or self.report_interval
        with yaspin(Spinners.dots, color='green') as yp:
            yp.text = 'checking'
            for i in range(timeout):
                report = self.get_report(sbomID, projectpath=projectpath)
                status = report.get('status') or report.get('message') or '(no message received)'
                eta = report.get('eta', '(no eta)')
                if 'pending' not in status.lower():
                    break
                for progress in wait(interval):
                    yp.text = f'uploading {sbomID=} {status=} {eta=} [checking again in {progress} seconds]'
            else:
                yp.text = f"check aborted due to exceeded timeout of {timeout} seconds"
        return sbomID, report

    def summary(self, sbomID, report=None, projectpath=None):
        report = report or self.get_report(sbomID, projectpath=projectpath)
        status = report.get('status')
        print(f'upload completed {sbomID=} {status=}')
